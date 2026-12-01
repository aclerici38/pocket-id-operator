package common

import (
	"context"
	stderrors "errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
	APIReader client.Reader
}

// EnsureClient sets the base client if it hasn't been initialized.
func (r *BaseReconciler) EnsureClient(fallback client.Client) {
	if r.Client == nil {
		r.Client = fallback
	}
}

// resourceKind returns a human-readable kind string for a managed resource.
func resourceKind(obj client.Object) string {
	switch obj.(type) {
	case *pocketidv1alpha1.PocketIDUser:
		return "PocketIDUser"
	case *pocketidv1alpha1.PocketIDUserGroup:
		return "PocketIDUserGroup"
	case *pocketidv1alpha1.PocketIDOIDCClient:
		return "PocketIDOIDCClient"
	case *pocketidv1alpha1.PocketIDInstance:
		return "PocketIDInstance"
	case *pocketidv1alpha1.PocketIDAPI:
		return "PocketIDAPI"
	case *pocketidv1alpha1.PocketIDCustomScope:
		return "PocketIDCustomScope"
	case *pocketidv1alpha1.PocketIDClaimMappingPolicy:
		return "PocketIDClaimMappingPolicy"
	default:
		return obj.GetObjectKind().GroupVersionKind().Kind
	}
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

	metrics.RecordReadiness(resourceKind(obj), obj.GetNamespace(), obj.GetName(), status == metav1.ConditionTrue)

	return nil
}

// InstanceValidationResult contains the result of instance validation
type InstanceValidationResult struct {
	Instance      *pocketidv1alpha1.PocketIDInstance
	ShouldRequeue bool
	RequeueAfter  time.Duration
	Error         error
}

// ValidateInstanceReady performs the common instance validation flow
func (r *BaseReconciler) ValidateInstanceReady(ctx context.Context, obj ConditionedResource, instance *pocketidv1alpha1.PocketIDInstance) *InstanceValidationResult {
	if !InstanceReady(instance) {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, "InstanceNotReady",
			fmt.Sprintf("Waiting for PocketID instance '%s/%s' to be ready", instance.Namespace, instance.Name))
		return &InstanceValidationResult{
			Instance:      instance,
			ShouldRequeue: true,
			RequeueAfter:  Requeue,
		}
	}
	if reason, message, blocked := InstanceVersionBlocked(instance); blocked {
		_ = r.SetReadyCondition(ctx, obj, metav1.ConditionFalse, reason, message)
		return &InstanceValidationResult{
			Instance:      instance,
			ShouldRequeue: true,
			RequeueAfter:  Requeue,
		}
	}

	return &InstanceValidationResult{
		Instance:      instance,
		ShouldRequeue: false,
	}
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
			logger.Error(err, "Failed to delete from PocketID")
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

// CreateOrAdoptResult contains the result of a create-or-adopt operation.
type CreateOrAdoptResult[T any] struct {
	// Resource is the created or adopted resource from Pocket-ID
	Resource T
	// IsNewlyCreated is true if the resource was newly created (not adopted)
	IsNewlyCreated bool
}

// CreateOrAdoptConfig contains the configuration for a create-or-adopt operation.
type CreateOrAdoptConfig[T any] struct {
	// ResourceKind is the human-readable kind name for logging (e.g., "user", "OIDC client")
	ResourceKind string
	// ResourceID is the identifier for logging (e.g., username, clientID)
	ResourceID string
	// Create attempts to create the resource and returns the created resource
	Create func() (T, error)
	// FindExisting attempts to find an existing resource for adoption
	FindExisting func() (T, error)
	// IsNil checks if the resource is nil (for generic nil checking)
	IsNil func(T) bool
}

// CreateOrAdopt implements the common create-or-adopt pattern for Pocket-ID resources.
// It tries to create the resource. If creation fails with "already exists",
// it attempts to find and adopt the existing resource.
// This should only be called when the resource has no status ID (i.e., first creation).
func CreateOrAdopt[T any](ctx context.Context, config CreateOrAdoptConfig[T]) (*CreateOrAdoptResult[T], error) {
	log := logf.FromContext(ctx)

	log.Info("Creating resource in Pocket-ID", "kind", config.ResourceKind, "id", config.ResourceID)
	resource, err := config.Create()
	if err != nil {
		if pocketid.IsAlreadyExistsError(err) {
			log.Info("Resource already exists in Pocket-ID, attempting to adopt", "kind", config.ResourceKind, "id", config.ResourceID)
			existing, findErr := config.FindExisting()
			if findErr != nil {
				return nil, fmt.Errorf("find existing %s after create conflict: %w", config.ResourceKind, findErr)
			}
			if config.IsNil(existing) {
				return nil, fmt.Errorf("create %s failed with conflict but could not find existing: %w", config.ResourceKind, err)
			}
			log.Info("Adopting existing resource from Pocket-ID", "kind", config.ResourceKind, "id", config.ResourceID)
			return &CreateOrAdoptResult[T]{Resource: existing, IsNewlyCreated: false}, nil
		}
		return nil, fmt.Errorf("create %s: %w", config.ResourceKind, err)
	}
	return &CreateOrAdoptResult[T]{Resource: resource, IsNewlyCreated: true}, nil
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

// IsReferencedByList checks if a resource is referenced by any item in a list.
// Items that are being deleted don't count, so resources referencing each other
// can't block each other's deletion forever.
//
// Parameters:
//   - ctx: context for the operation
//   - c: the client to use for listing
//   - indexKey: the field index key to try first (e.g., common.UserGroupUserRefIndexKey)
//   - indexValue: the value to match in the index (e.g., "namespace/name")
//   - list: an empty ObjectList to populate (e.g., &PocketIDUserGroupList{})
//   - predicate: a function that checks if a single item references the resource
func IsReferencedByList(
	ctx context.Context,
	c client.Client,
	indexKey string,
	indexValue string,
	list client.ObjectList,
	predicate func(item client.Object) bool,
) (bool, error) {
	indexed := c.List(ctx, list, client.MatchingFields{indexKey: indexValue}) == nil
	if !indexed {
		if err := c.List(ctx, list); err != nil {
			return false, err
		}
	}

	items, err := meta.ExtractList(list)
	if err != nil {
		return false, err
	}

	for _, item := range items {
		obj := item.(client.Object)
		if obj.GetDeletionTimestamp().IsZero() && (indexed || predicate(obj)) {
			return true, nil
		}
	}

	return false, nil
}

// SelectsInstance reports whether selector selects instance.
func SelectsInstance(ctx context.Context, c client.Client, selector *metav1.LabelSelector, instance *pocketidv1alpha1.PocketIDInstance) bool {
	selected, err := SelectInstance(ctx, c, selector)
	return err == nil && selected.UID == instance.UID
}

// InstanceReady checks if a PocketIDInstance has the Ready condition set to True
func InstanceReady(instance *pocketidv1alpha1.PocketIDInstance) bool {
	for _, cond := range instance.Status.Conditions {
		if cond.Type == "Ready" && cond.Status == metav1.ConditionTrue {
			return true
		}
	}
	return false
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
