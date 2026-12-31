/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/oapi-codegen/nullable"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	// APIFinalizer ensures the API is deleted from Pocket-ID before the CR is removed.
	APIFinalizer = "pocketid.internal/api-finalizer"
	// legacyOIDCClientRefFinalizer was added to APIs that an OIDC client granted access to. It is only removed now.
	legacyOIDCClientRefFinalizer = "pocketid.internal/oidc-client-api-finalizer"
)

// Reconciler reconciles a PocketIDAPI object
type Reconciler struct {
	common.BaseReconciler
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidapis,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidapis/status,verbs=patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidoidcclients,verbs=get;list;watch

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	api := &pocketidinternalv1alpha1.PocketIDAPI{}
	if err := r.Get(ctx, req.NamespacedName, api); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDAPI", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDAPI", "name", api.Name)

	if !api.DeletionTimestamp.IsZero() {
		return r.ReconcileDelete(ctx, api)
	}

	if err := common.AddFinalizer(ctx, r.Client, api, APIFinalizer); err != nil {
		log.Error(err, "Failed to add API finalizer")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, api.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, api, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if !r.ValidateInstanceReady(ctx, api, instance) {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	apiClient, result, err := r.GetAPIClientOrRequeue(ctx, api, instance)
	if result != nil {
		return *result, err
	}

	// No API ID yet, create or adopt.
	if api.Status.APIID == "" {
		requeue, err := r.createOrAdoptAPI(ctx, api, apiClient)
		if err != nil {
			log.Error(err, "Failed to create or adopt API")
			_ = r.SetReadyCondition(ctx, api, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
		if requeue {
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		return common.ApplyResync(ctrl.Result{}), nil
	}

	current, err := r.pushAPIState(ctx, api, apiClient)
	if err != nil {
		if pocketid.IsNotFoundError(err) && !pocketid.IsClientNotFoundError(err) {
			log.Info("API was deleted externally, will recreate", "apiID", api.Status.APIID)
			metrics.ExternalDeletions.WithLabelValues("PocketIDAPI").Inc()
			if err := r.clearAPIStatus(ctx, api); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		log.Error(err, "Failed to push API state")
		_ = r.SetReadyCondition(ctx, api, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	if err := r.updateAPIStatus(ctx, api, current); err != nil {
		log.Error(err, "Failed to update API status")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	_ = r.SetReadyCondition(ctx, api, metav1.ConditionTrue, "Reconciled", "API is in sync")

	return common.ApplyResync(ctrl.Result{}), nil
}

// FindExistingAPI returns an existing API in Pocket-ID matching the resource, or nil.
func (r *Reconciler) FindExistingAPI(ctx context.Context, apiClient *pocketid.Client, resource string) (*pid.APIResponseDto, error) {
	log := logf.FromContext(ctx)

	log.Info("Checking if API exists in Pocket-ID", "resource", resource)
	for candidate, err := range pid.All[pid.APIResponseDto](func(page int) (*http.Response, error) {
		return apiClient.ListAPIs(ctx, &pid.ListAPIsParams{Search: &resource, PaginationPage: &page})
	}) {
		if err != nil {
			return nil, fmt.Errorf("list APIs: %w", err)
		}
		// The built-in API is read-only, so a spec claiming its resource is left for Create to reject.
		if candidate.Resource == resource && candidate.ID != pocketid.BuiltInAPIID {
			log.Info("Found existing API with matching resource", "resource", resource, "apiID", candidate.ID)
			return &candidate, nil
		}
	}

	return nil, nil
}

// createOrAdoptAPI creates or adopts the API when no status ID exists.
// Adoption matches on the immutable resource identifier. Returns (requeue, error).
func (r *Reconciler) createOrAdoptAPI(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI, apiClient *pocketid.Client) (bool, error) {
	log := logf.FromContext(ctx)
	name := apiName(api)
	resource := api.Spec.Resource

	// Search by resource first: Pocket-ID does not necessarily reject a duplicate
	// resource, so adopt an existing match rather than risk creating a second API.
	existing, err := r.FindExistingAPI(ctx, apiClient, resource)
	if err != nil {
		return false, fmt.Errorf("search for existing API by resource: %w", err)
	}
	if existing != nil {
		log.Info("Adopting existing API", "resource", resource, "apiID", existing.ID)
		metrics.ResourceOperations.WithLabelValues("PocketIDAPI", "adopted").Inc()
		return true, r.setAPIID(ctx, api, existing.ID)
	}

	created, _, err := common.CreateOrAdopt(ctx, "PocketIDAPI", resource,
		func() (*pid.APIResponseDto, error) {
			return pid.Decode[*pid.APIResponseDto](apiClient.CreateAPI(ctx, pid.APICreateDto{Name: name, Resource: resource}))
		},
		func() (*pid.APIResponseDto, error) { return r.FindExistingAPI(ctx, apiClient, resource) },
	)
	if err != nil {
		return false, err
	}
	return true, r.setAPIID(ctx, api, created.ID)
}

// pushAPIState writes the spec's name, signing algorithm, client, permissions and CIMD access, and
// returns the API as it stands afterwards. The operator is the sole owner: the permission set is
// replaced with exactly the spec's permissions, so permissions added out-of-band are removed.
func (r *Reconciler) pushAPIState(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI, apiClient *pocketid.Client) (pid.APIResponseDto, error) {
	clientID, err := r.resolveClientID(ctx, api, apiClient)
	if err != nil {
		return pid.APIResponseDto{}, err
	}

	id := api.Status.APIID
	if err := pid.Check(apiClient.PatchAPI(ctx, id, pid.PatchAPIJSONRequestBody{
		Name: new(apiName(api)),
		// An unset algorithm sends "", which moves the API back to the default key.
		AccessTokenSigningAlg: new(pid.PatchAPIJSONBodyAccessTokenSigningAlg(api.Spec.AccessTokenSigningAlg)),
		ClientID:              clientID,
	})); err != nil {
		return pid.APIResponseDto{}, fmt.Errorf("update API: %w", err)
	}

	// Pocket-ID matches permissions by key, so their IDs survive the replacement.
	current, err := pid.Decode[pid.APIResponseDto](apiClient.UpdateAPIPermissions(ctx, id, pid.APIPermissionsUpdateDto{
		Permissions: nullable.NewNullableWithValue(buildPermissionInputs(api.Spec.Permissions)),
	}))
	if err != nil {
		return pid.APIResponseDto{}, fmt.Errorf("update API permissions: %w", err)
	}

	// A permission created just now has an ID only Pocket-ID knows, so CIMD access is resolved
	// against the permissions response.
	enabled, permissionIDs := cimdAccess(api, current)
	current, err = pid.Decode[pid.APIResponseDto](apiClient.UpdateMetadataDocumentClientAccess(ctx, id, pid.APICIMDAccessUpdateDto{
		Enabled:       &enabled,
		PermissionIDs: nullable.NewNullableWithValue(permissionIDs),
	}))
	if err != nil {
		return pid.APIResponseDto{}, fmt.Errorf("set API CIMD access: %w", err)
	}
	return current, nil
}

// resolveClientID returns the Pocket-ID ID of the client spec.tokenExchange selects, or null when
// unset. A clientID is passed through as is: Pocket-ID rejects an unknown one on the API write.
func (r *Reconciler) resolveClientID(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI, apiClient *pocketid.Client) (nullable.Nullable[string], error) {
	exchange := api.Spec.TokenExchange
	switch {
	case exchange == nil:
		return nullable.NewNullNullable[string](), nil
	case exchange.ClientID != "":
		return nullable.NewNullableWithValue(exchange.ClientID), nil
	case exchange.ClientName != "":
		return clientIDByName(ctx, apiClient, exchange.ClientName)
	}

	ref := exchange.ClientRef
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := r.Get(ctx, common.RefKey(ref.Namespace, ref.Name, api.Namespace), oidcClient); err != nil {
		return nil, fmt.Errorf("get OIDC client %s: %w", ref.Name, err)
	}
	// Don't require Ready: clients wait for their APIs to be Ready, so the two could deadlock.
	if oidcClient.Status.ClientID == "" {
		return nil, fmt.Errorf("OIDC client %s has no ClientID in status", ref.Name)
	}
	return nullable.NewNullableWithValue(oidcClient.Status.ClientID), nil
}

// clientIDByName returns the ID of the only client with the name. CIMD clients are skipped, since
// they are public and can't exchange tokens.
func clientIDByName(ctx context.Context, apiClient *pocketid.Client, name string) (nullable.Nullable[string], error) {
	var ids []string
	for c, err := range pid.All[pid.ClientWithAllowedGroupsDto](func(page int) (*http.Response, error) {
		return apiClient.ListClients(ctx, &pid.ListClientsParams{Search: &name, PaginationPage: &page})
	}) {
		if err != nil {
			return nil, fmt.Errorf("list OIDC clients: %w", err)
		}
		if c.Name == name && c.ClientType != pocketid.ClientTypeCIMD {
			ids = append(ids, c.ID)
		}
	}
	if len(ids) != 1 {
		return nil, fmt.Errorf("%d OIDC clients are named %q, expected exactly one", len(ids), name)
	}
	return nullable.NewNullableWithValue(ids[0]), nil
}

// apiName returns the Pocket-ID name for the API: spec.name if set, else metadata.name.
func apiName(api *pocketidinternalv1alpha1.PocketIDAPI) string {
	if api.Spec.Name != "" {
		return api.Spec.Name
	}
	return api.Name
}

func (r *Reconciler) setAPIID(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI, id string) error {
	if err := common.CheckUnmanaged(ctx, r.Client, &pocketidinternalv1alpha1.PocketIDAPIList{}, api, api.Spec.InstanceSelector, id,
		func(o client.Object) (string, *metav1.LabelSelector) {
			other := o.(*pocketidinternalv1alpha1.PocketIDAPI)
			return other.Status.APIID, other.Spec.InstanceSelector
		}); err != nil {
		return err
	}
	base := api.DeepCopy()
	api.Status.APIID = id
	return common.PatchStatus(ctx, r.Client, api, base)
}

func (r *Reconciler) clearAPIStatus(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI) error {
	return r.ClearStatusField(ctx, api, func() {
		api.Status.APIID = ""
	})
}

func (r *Reconciler) updateAPIStatus(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI, current pid.APIResponseDto) error {
	base := api.DeepCopy()
	api.Status.APIID = current.ID
	api.Status.Name = current.Name
	api.Status.Resource = current.Resource
	api.Status.CreatedAt = current.CreatedAt.Format(time.RFC3339)
	api.Status.CIMDAccess = current.AllowCIMDClients
	api.Status.Permissions = observedPermissions(current.Permissions)
	return common.PatchStatus(ctx, r.Client, api, base)
}

func (r *Reconciler) ReconcileDelete(ctx context.Context, api *pocketidinternalv1alpha1.PocketIDAPI) (ctrl.Result, error) {
	referencedByOIDCClient, err := common.IsReferenced(ctx, r.Client, &pocketidinternalv1alpha1.PocketIDOIDCClientList{},
		common.OIDCClientAPIAccessIndexKey, client.ObjectKeyFromObject(api).String())
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to check PocketIDOIDCClient references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referencedByOIDCClient {
		logf.FromContext(ctx).Info("API is referenced by PocketIDOIDCClient, blocking deletion", "api", api.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, api, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDOIDCClient")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	result, err := r.ReconcileDeleteWithPocketID(
		ctx,
		api,
		api.Status.APIID,
		api.Spec.InstanceSelector,
		[]string{APIFinalizer, legacyOIDCClientRefFinalizer},
		func(ctx context.Context, apiClient *pocketid.Client, id string) error {
			if err := pid.Check(apiClient.DeleteAPI(ctx, id)); err != nil {
				return err
			}
			metrics.ResourceOperations.WithLabelValues("PocketIDAPI", "deleted").Inc()
			return nil
		},
	)
	if err == nil && result == (ctrl.Result{}) {
		metrics.DeleteReadinessGauge("PocketIDAPI", api.Namespace, api.Name)
	}
	return result, err
}

// clientIDChanged passes an OIDC client getting a new ID, which is all an API reads from it.
func clientIDChanged() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldClient, okOld := e.ObjectOld.(*pocketidinternalv1alpha1.PocketIDOIDCClient)
			newClient, okNew := e.ObjectNew.(*pocketidinternalv1alpha1.PocketIDOIDCClient)
			return okOld && okNew && newClient.Status.ClientID != "" && newClient.Status.ClientID != oldClient.Status.ClientID
		},
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDAPI{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&pocketidinternalv1alpha1.PocketIDOIDCClient{}, common.EnqueueReferrers(r.Client, &pocketidinternalv1alpha1.PocketIDAPIList{}, common.APIClientRefIndexKey),
			builder.WithPredicates(clientIDChanged())).
		Watches(&pocketidinternalv1alpha1.PocketIDInstance{}, common.EnqueueInstanceDependents(r.Client, &pocketidinternalv1alpha1.PocketIDAPIList{}),
			builder.WithPredicates(common.InstanceBecameUsable())).
		Named("pocketidapi").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}
