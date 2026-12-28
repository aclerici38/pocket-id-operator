package common

import (
	"bytes"
	"context"
	stderrors "errors"
	"fmt"
	"maps"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

// ConditionedResource represents any resource that has status conditions
type ConditionedResource interface {
	client.Object
	GetConditions() *[]metav1.Condition
}

// BaseReconciler provides common reconciliation utilities for all controllers
type BaseReconciler struct {
	client.Client
	// APIReader reads from the API server directly, for objects the cache doesn't hold or may hold stale.
	APIReader client.Reader
	Disabled  DisabledFeatures
}

// SetReadyCondition updates the Ready condition on a resource
func (r *BaseReconciler) SetReadyCondition(ctx context.Context, obj ConditionedResource, status metav1.ConditionStatus, reason, message string) error {
	logger := logf.FromContext(ctx)

	base := obj.DeepCopyObject().(client.Object)

	meta.SetStatusCondition(obj.GetConditions(), metav1.Condition{
		Type:               "Ready",
		Status:             status,
		ObservedGeneration: obj.GetGeneration(),
		LastTransitionTime: metav1.Now(),
		Reason:             reason,
		Message:            message,
	})

	if err := PatchStatus(ctx, r.Client, obj, base); err != nil {
		logger.Error(err, "Failed to update status condition")
		return err
	}

	kind := obj.GetObjectKind().GroupVersionKind().Kind
	if gvk, err := apiutil.GVKForObject(obj, r.Scheme()); err == nil {
		kind = gvk.Kind
	}
	metrics.RecordReadiness(kind, obj.GetNamespace(), obj.GetName(), status == metav1.ConditionTrue)

	return nil
}

// ValidateInstanceReady reports whether the instance is ready for obj to reconcile against,
// setting obj's Ready condition to say what it waits for when it isn't.
func (r *BaseReconciler) ValidateInstanceReady(ctx context.Context, obj ConditionedResource, instance *pocketidv1alpha1.PocketIDInstance) bool {
	if !meta.IsStatusConditionTrue(instance.Status.Conditions, "Ready") {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "InstanceNotReady",
			fmt.Sprintf("Waiting for PocketID instance '%s/%s' to be ready", instance.Namespace, instance.Name))
		return false
	}
	if reason, message, blocked := InstanceVersionBlocked(instance); blocked {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, reason, message)
		return false
	}
	return true
}

// GetAPIClientOrRequeue creates an API client for the instance, or returns a requeue result if not ready.
func (r *BaseReconciler) GetAPIClientOrRequeue(ctx context.Context, obj ConditionedResource, instance *pocketidv1alpha1.PocketIDInstance) (*pocketid.Client, *ctrl.Result, error) {
	logger := logf.FromContext(ctx)

	apiClient, err := GetAPIClient(ctx, r.Client, r.APIReader, instance)
	if err != nil {
		if stderrors.Is(err, ErrAPIClientNotReady) {
			logger.Info("API client not ready, requeuing")
			_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "APIClientNotReady",
				fmt.Sprintf("Waiting for API client for instance '%s/%s'", instance.Namespace, instance.Name))
			return nil, &ctrl.Result{RequeueAfter: Requeue}, nil
		}

		logger.Error(err, "Failed to get API client")
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "APIClientError", err.Error())
		return nil, &ctrl.Result{}, err
	}

	return apiClient, nil, nil
}

// DeleteFromPocketIDFunc is a function that deletes a resource from PocketID by ID
type DeleteFromPocketIDFunc func(ctx context.Context, apiClient *pocketid.Client, id string) error

// MergePatch sends obj's changes from base as a merge patch under an optimistic lock. Unlike
// Update, it leaves every other field as stored: a round trip through the Go types would rewrite
// a CR's spec (24h as 24h0m0s) and drop fields newer than the client's API types.
func MergePatch(ctx context.Context, c client.Client, obj, base client.Object) error {
	return c.Patch(ctx, obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

// AddFinalizer adds a finalizer to an object, writing it only if it was missing.
func AddFinalizer(ctx context.Context, c client.Client, obj client.Object, finalizer string) error {
	if controllerutil.ContainsFinalizer(obj, finalizer) {
		return nil
	}
	base := obj.DeepCopyObject().(client.Object)
	controllerutil.AddFinalizer(obj, finalizer)
	return MergePatch(ctx, c, obj, base)
}

// RemoveFinalizers removes finalizers from an object in a single write, skipping it if none are present.
func RemoveFinalizers(ctx context.Context, c client.Client, obj client.Object, finalizers ...string) error {
	base := obj.DeepCopyObject().(client.Object)
	removed := false
	for _, f := range finalizers {
		removed = controllerutil.RemoveFinalizer(obj, f) || removed
	}
	if !removed {
		return nil
	}
	// The cache can still return an object whose last finalizer was just removed.
	return client.IgnoreNotFound(MergePatch(ctx, c, obj, base))
}

// ReconcileDeleteWithPocketID provides a common deletion pattern for PocketID-backed resources
// statusID: the ID of the resource in PocketID (from status field)
// instanceSelector: the label selector for finding the PocketIDInstance
// finalizers: the finalizers to remove once the resource is gone from PocketID
// deleteFunc: the function to call to delete the resource from PocketID
func (r *BaseReconciler) ReconcileDeleteWithPocketID(
	ctx context.Context,
	obj client.Object,
	statusID string,
	instanceSelector *metav1.LabelSelector,
	finalizers []string,
	deleteFunc DeleteFromPocketIDFunc,
) (ctrl.Result, error) {
	logger := logf.FromContext(ctx)

	// If no ID in status, resource was never created in PocketID
	if statusID == "" {
		logger.Info("No status ID found, removing finalizer without API call")
		if err := RemoveFinalizers(ctx, r.Client, obj, finalizers...); err != nil {
			logger.Error(err, "Failed to remove finalizer")
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil
	}

	// Select the instance
	instance, err := SelectInstance(ctx, r.Client, instanceSelector)
	if err != nil {
		if stderrors.Is(err, ErrNoInstance) {
			logger.Info("No PocketIDInstance found, removing finalizer without API call", "statusID", statusID)
			if err := RemoveFinalizers(ctx, r.Client, obj, finalizers...); err != nil {
				logger.Error(err, "Failed to remove finalizer")
				return ctrl.Result{}, err
			}
			return ctrl.Result{}, nil
		}
		logger.Error(err, "Failed to select instance")
		return ctrl.Result{}, err
	}

	if reason, _, blocked := InstanceVersionBlocked(instance); blocked {
		logger.Info("Instance version unknown or unsupported, delaying delete", "statusID", statusID, "reason", reason)
		return ctrl.Result{RequeueAfter: Requeue}, nil
	}

	apiClient, err := GetAPIClient(ctx, r.Client, r.APIReader, instance)
	if err != nil {
		if stderrors.Is(err, ErrAPIClientNotReady) {
			logger.Info("API client not ready for delete, requeuing", "statusID", statusID)
			return ctrl.Result{RequeueAfter: Requeue}, nil
		}
		logger.Error(err, "Failed to get API client for delete")
		return ctrl.Result{}, err
	}

	// An object already gone from Pocket-ID is the outcome the delete wanted, so it must
	// not hold the finalizer.
	logger.Info("Deleting from PocketID", "statusID", statusID)
	if err := deleteFunc(ctx, apiClient, statusID); err != nil {
		if !pocketid.IsNotFoundError(err) {
			return ctrl.Result{}, err
		}
		logger.Info("Already absent from PocketID, treating delete as complete", "statusID", statusID)
	}

	// Remove finalizer
	if err := RemoveFinalizers(ctx, r.Client, obj, finalizers...); err != nil {
		logger.Error(err, "Failed to remove finalizer")
		return ctrl.Result{}, err
	}

	logger.Info("Successfully deleted")
	return ctrl.Result{}, nil
}

// CreateOrAdopt creates a Pocket-ID resource, or adopts the existing one when Pocket-ID reports
// a conflict, and counts the operation under kind. It reports whether the resource was created.
// It is only for a resource with no status ID yet.
func CreateOrAdopt[T any](ctx context.Context, kind, id string, create, findExisting func() (*T, error)) (*T, bool, error) {
	log := logf.FromContext(ctx).WithValues("kind", kind, "id", id)

	log.Info("Creating resource in Pocket-ID")
	resource, err := create()
	if err == nil {
		metrics.ResourceOperations.WithLabelValues(kind, "created").Inc()
		return resource, true, nil
	}
	if !pocketid.IsAlreadyExistsError(err) {
		return nil, false, fmt.Errorf("create %s: %w", kind, err)
	}
	log.Info("Resource already exists in Pocket-ID, adopting")
	existing, findErr := findExisting()
	if findErr != nil {
		return nil, false, fmt.Errorf("find existing %s after create conflict: %w", kind, findErr)
	}
	if existing == nil {
		return nil, false, fmt.Errorf("create %s failed with conflict but could not find existing: %w", kind, err)
	}
	metrics.ResourceOperations.WithLabelValues(kind, "adopted").Inc()
	return existing, false, nil
}

// ClearStatusField clears a status field on an object using a patch.
func (r *BaseReconciler) ClearStatusField(ctx context.Context, obj client.Object, clearFunc func()) error {
	base := obj.DeepCopyObject().(client.Object)
	clearFunc()
	return PatchStatus(ctx, r.Client, obj, base)
}

// PatchStatus merge-patches obj's status against base, skipping the request when nothing changed.
func PatchStatus(ctx context.Context, c client.Client, obj, base client.Object) error {
	data, err := client.MergeFrom(base).Data(obj)
	if err != nil {
		return err
	}
	if string(data) == "{}" {
		return nil
	}
	return c.Status().Patch(ctx, obj, client.RawPatch(types.MergePatchType, data))
}

// ErrAlreadyManaged marks a Pocket-ID resource that another custom resource of the same kind already manages.
var ErrAlreadyManaged = stderrors.New("already managed by another resource")

// CheckUnmanaged returns ErrAlreadyManaged when another object in list holds id in its status for the
// instance selector selects, so two custom resources never manage, and delete, the same resource.
// An object being deleted still holds its ID, since its deletion would remove the resource.
// owner returns an item's status ID and instance selector.
func CheckUnmanaged(ctx context.Context, c client.Client, list client.ObjectList, obj client.Object, selector *metav1.LabelSelector, id string, owner func(client.Object) (string, *metav1.LabelSelector)) error {
	if err := c.List(ctx, list); err != nil {
		return err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return err
	}
	for _, item := range items {
		other := item.(client.Object)
		otherID, otherSelector := owner(other)
		if client.ObjectKeyFromObject(other) == client.ObjectKeyFromObject(obj) || otherID != id {
			continue
		}
		instance, err := SelectInstance(ctx, c, selector)
		if err != nil {
			return err
		}
		if SelectsInstance(ctx, c, otherSelector, instance) {
			return fmt.Errorf("%w: %s holds %s", ErrAlreadyManaged, client.ObjectKeyFromObject(other), id)
		}
	}
	return nil
}

// SelectsInstance reports whether selector selects instance.
func SelectsInstance(ctx context.Context, c client.Client, selector *metav1.LabelSelector, instance *pocketidv1alpha1.PocketIDInstance) bool {
	selected, err := SelectInstance(ctx, c, selector)
	return err == nil && selected.UID == instance.UID
}

// instanceDependents returns a request for each object of list's kind whose instanceSelector
// selects instance. A nil selector selects every instance, as in SelectInstance.
func instanceDependents(ctx context.Context, c client.Reader, list client.ObjectList, instance client.Object) []reconcile.Request {
	if err := c.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list instance dependents", "instance", client.ObjectKeyFromObject(instance))
		return nil
	}
	items, _ := meta.ExtractList(list)
	var requests []reconcile.Request
	for _, item := range items {
		dependent := item.(interface {
			client.Object
			GetInstanceSelector() *metav1.LabelSelector
		})
		sel := dependent.GetInstanceSelector()
		if s, err := metav1.LabelSelectorAsSelector(sel); sel == nil || (err == nil && s.Matches(labels.Set(instance.GetLabels()))) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(dependent)})
		}
	}
	return requests
}

// EnqueueInstanceDependents enqueues the objects of list's kind that select the changed instance.
func EnqueueInstanceDependents(c client.Reader, list client.ObjectList) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		return instanceDependents(ctx, c, list.DeepCopyObject().(client.ObjectList), obj)
	})
}

// InstanceBecameUsable passes an instance update after which dependents may write to it again,
// so they reconcile at once instead of at their resync: a rollout may bring the instance back
// with an empty database, as after a recreate or without persistence.
func InstanceBecameUsable() predicate.Predicate {
	usable := func(obj client.Object) bool {
		instance, ok := obj.(*pocketidv1alpha1.PocketIDInstance)
		if !ok || !meta.IsStatusConditionTrue(instance.Status.Conditions, "Ready") {
			return false
		}
		_, _, blocked := InstanceVersionBlocked(instance)
		return !blocked
	}
	return predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
		return !usable(e.ObjectOld) && usable(e.ObjectNew)
	}}
}

// OwnedSecretChanged passes a deleted Secret, or one whose data changed, so it is repaired without
// waiting for a resync. Creates are dropped, since the operator makes them.
func OwnedSecretChanged() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSecret, okOld := e.ObjectOld.(*corev1.Secret)
			newSecret, okNew := e.ObjectNew.(*corev1.Secret)
			return okOld && okNew && !maps.EqualFunc(oldSecret.Data, newSecret.Data, bytes.Equal)
		},
	}
}

var (
	ErrNoInstance       = stderrors.New("no PocketIDInstance found")
	ErrMultipleInstance = stderrors.New("multiple PocketIDInstances found")
)

// SelectInstance finds a PocketIDInstance by label selector
func SelectInstance(ctx context.Context, c client.Client, selector *metav1.LabelSelector) (*pocketidv1alpha1.PocketIDInstance, error) {
	instances := &pocketidv1alpha1.PocketIDInstanceList{}
	listOpts := []client.ListOption{}

	selectorString := "default instance"
	if selector != nil {
		parsed, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			return nil, fmt.Errorf("invalid instanceSelector: %w", err)
		}
		selectorString = parsed.String()
		listOpts = append(listOpts, client.MatchingLabelsSelector{Selector: parsed})
	}

	if err := c.List(ctx, instances, listOpts...); err != nil {
		return nil, err
	}

	if len(instances.Items) == 0 {
		return nil, fmt.Errorf("%w for selector %q", ErrNoInstance, selectorString)
	}
	if len(instances.Items) > 1 {
		return nil, fmt.Errorf("%w for selector %q", ErrMultipleInstance, selectorString)
	}

	return &instances.Items[0], nil
}
