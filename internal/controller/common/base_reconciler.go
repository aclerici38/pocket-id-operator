package common

import (
	"context"
	stderrors "errors"
	"fmt"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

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
func (r *BaseReconciler) ValidateInstanceReady(ctx context.Context, obj ConditionedResource, instance *pocketidv1alpha1.PocketIDInstance, uid *string) bool {
	if !meta.IsStatusConditionTrue(instance.Status.Conditions, "Ready") {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "InstanceNotReady",
			fmt.Sprintf("Waiting for PocketID instance '%s/%s' to be ready", instance.Namespace, instance.Name))
		return false
	}
	if reason, message, blocked := InstanceVersionBlocked(instance); blocked {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, reason, message)
		return false
	}
	return r.ValidateInstanceBinding(ctx, obj, instance, uid)
}

// ValidateInstanceBinding pins a resource before its first remote write, including legacy
// resources which already have a remote ID but predate instance tracking.
func (r *BaseReconciler) ValidateInstanceBinding(ctx context.Context, obj ConditionedResource, instance *pocketidv1alpha1.PocketIDInstance, uid *string) bool {
	selected := string(instance.UID)
	if *uid == selected {
		return true
	}
	if *uid != "" {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "InstanceBindingMismatch", fmt.Sprintf("Selected instance %s has UID %s; restore the binding to UID %s", client.ObjectKeyFromObject(instance), selected, *uid))
		return false
	}
	base := obj.DeepCopyObject().(client.Object)
	*uid = selected
	// The binding must be durable before sending any request against this instance.
	if err := r.Status().Patch(ctx, obj, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
		logf.FromContext(ctx).Error(err, "Could not bind resource to instance")
		return false
	}
	return *uid == selected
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

// AddFinalizer adds a finalizer to an object, writing it only if it was missing.
func AddFinalizer(ctx context.Context, c client.Client, obj client.Object, finalizer string) error {
	if !controllerutil.AddFinalizer(obj, finalizer) {
		return nil
	}
	return c.Update(ctx, obj)
}

// RemoveFinalizers removes finalizers from an object in a single write, skipping it if none are present.
func RemoveFinalizers(ctx context.Context, c client.Client, obj client.Object, finalizers ...string) error {
	removed := false
	for _, f := range finalizers {
		removed = controllerutil.RemoveFinalizer(obj, f) || removed
	}
	if !removed {
		return nil
	}
	return c.Update(ctx, obj)
}

// ReconcileReferencedDelete keeps a referenced resource available to dependents
// while deletion is blocked, provided its existing binding still matches.
func (r *BaseReconciler) ReconcileReferencedDelete(ctx context.Context, obj ConditionedResource, selector *metav1.LabelSelector, uid *string, message string) (ctrl.Result, error) {
	result := ctrl.Result{RequeueAfter: Requeue}
	if *uid != "" {
		instance, err := SelectInstance(ctx, r.Client, selector)
		if err != nil {
			return result, r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		}
		if !r.ValidateInstanceBinding(ctx, obj, instance, uid) {
			return result, nil
		}
	}
	return result, r.SetReadyCondition(ctx, obj, metav1.ConditionTrue, "DeletionBlocked", message)
}

// ReconcileDeleteWithPocketID provides a common deletion pattern for PocketID-backed resources
// statusID: the ID of the resource in PocketID (from status field)
// instanceSelector: the label selector for finding the PocketIDInstance
// finalizers: the finalizers to remove once the resource is gone from PocketID
// deleteFunc: the function to call to delete the resource from PocketID
func (r *BaseReconciler) ReconcileDeleteWithPocketID(
	ctx context.Context,
	obj ConditionedResource,
	statusID string,
	instanceSelector *metav1.LabelSelector,
	instanceUID *string,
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

	if !r.ValidateInstanceBinding(ctx, obj, instance, instanceUID) {
		return ctrl.Result{RequeueAfter: Requeue}, nil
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

// SelectsInstance reports whether selector selects instance.
func SelectsInstance(ctx context.Context, c client.Client, selector *metav1.LabelSelector, instance *pocketidv1alpha1.PocketIDInstance) bool {
	selected, err := SelectInstance(ctx, c, selector)
	return err == nil && selected.UID == instance.UID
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
