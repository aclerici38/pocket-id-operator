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

package customscope

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	// CustomScopeFinalizer ensures the scope is deleted from Pocket-ID before the CR is removed.
	CustomScopeFinalizer = "pocketid.internal/custom-scope-finalizer"
	// ClaimMappingPolicyScopeFinalizer blocks deletion while a claim mapping policy still releases claims with this scope.
	ClaimMappingPolicyScopeFinalizer = "pocketid.internal/claim-mapping-policy-scope-finalizer"
)

// Reconciler reconciles a PocketIDCustomScope object
type Reconciler struct {
	client.Client
	common.BaseReconciler
	APIReader client.Reader
	Scheme    *runtime.Scheme
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies,verbs=get;list;watch

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	r.EnsureClient(r.Client)

	scope := &pocketidinternalv1alpha1.PocketIDCustomScope{}
	if err := r.Get(ctx, req.NamespacedName, scope); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDCustomScope", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDCustomScope", "name", scope.Name)

	if !scope.DeletionTimestamp.IsZero() {
		return r.ReconcileDelete(ctx, scope)
	}

	updatedFinalizers, err := r.reconcileFinalizers(ctx, scope)
	if err != nil {
		log.Error(err, "Failed to reconcile custom scope finalizers")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if updatedFinalizers {
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, scope.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if validationResult := r.ValidateInstanceReady(ctx, scope, instance); validationResult.ShouldRequeue {
		return ctrl.Result{RequeueAfter: validationResult.RequeueAfter}, validationResult.Error
	}

	apiClient, result, err := r.GetAPIClientOrRequeue(ctx, scope, instance)
	if result != nil {
		return *result, err
	}

	// No scope ID yet, create or adopt.
	if scope.Status.ScopeID == "" {
		if err := r.createOrAdoptScope(ctx, scope, apiClient); err != nil {
			log.Error(err, "Failed to create or adopt custom scope")
			_ = r.SetReadyCondition(ctx, scope, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	current, err := pid.Decode[pid.CustomScopeDto](apiClient.UpdateCustomOIDCScope(ctx, scope.Status.ScopeID, scopeInput(scope)))
	if err != nil {
		if pocketid.IsNotFoundError(err) {
			log.Info("Custom scope was deleted externally, will recreate", "scopeID", scope.Status.ScopeID)
			metrics.ExternalDeletions.WithLabelValues("PocketIDCustomScope").Inc()
			if err := r.ClearStatusField(ctx, scope, func() { scope.Status.ScopeID = "" }); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		log.Error(err, "Failed to update custom scope")
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	base := scope.DeepCopy()
	scope.Status.Name = current.Name
	scope.Status.CreatedAt = current.CreatedAt.Format(time.RFC3339)
	if err := common.PatchStatus(ctx, r.Client, scope, base); err != nil {
		log.Error(err, "Failed to update custom scope status")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	_ = r.SetReadyCondition(ctx, scope, metav1.ConditionTrue, "Reconciled", "Custom scope is in sync")

	return common.ApplyResync(ctrl.Result{}), nil
}

// createOrAdoptScope creates the scope, or adopts the one Pocket-ID already has under its key,
// which is unique.
func (r *Reconciler) createOrAdoptScope(ctx context.Context, scope *pocketidinternalv1alpha1.PocketIDCustomScope, apiClient *pocketid.Client) error {
	key := scope.Spec.Key
	result, err := common.CreateOrAdopt(ctx, common.CreateOrAdoptConfig[*pid.CustomScopeDto]{
		ResourceKind: "custom scope",
		ResourceID:   key,
		Create: func() (*pid.CustomScopeDto, error) {
			return pid.Decode[*pid.CustomScopeDto](apiClient.CreateCustomOIDCScope(ctx, scopeInput(scope)))
		},
		FindExisting: func() (*pid.CustomScopeDto, error) {
			for candidate, err := range pid.All[pid.CustomScopeDto](func(page int) (*http.Response, error) {
				return apiClient.ListCustomOIDCScopes(ctx, &pid.ListCustomOIDCScopesParams{Search: &key, PaginationPage: &page})
			}) {
				if err != nil {
					return nil, fmt.Errorf("list custom scopes: %w", err)
				}
				if candidate.Key == key {
					return &candidate, nil
				}
			}
			return nil, nil
		},
		IsNil: func(s *pid.CustomScopeDto) bool { return s == nil },
	})
	if err != nil {
		return err
	}

	operation := "adopted"
	if result.IsNewlyCreated {
		operation = "created"
	}
	metrics.ResourceOperations.WithLabelValues("PocketIDCustomScope", operation).Inc()

	base := scope.DeepCopy()
	scope.Status.ScopeID = result.Resource.ID
	return common.PatchStatus(ctx, r.Client, scope, base)
}

func scopeInput(scope *pocketidinternalv1alpha1.PocketIDCustomScope) pid.CustomScopeInputDto {
	name := scope.Spec.Name
	if name == "" {
		name = scope.Name
	}
	return pid.CustomScopeInputDto{Key: scope.Spec.Key, Name: name, Description: scope.Spec.Description}
}

func (r *Reconciler) reconcileFinalizers(ctx context.Context, scope *pocketidinternalv1alpha1.PocketIDCustomScope) (bool, error) {
	referenced, err := r.isScopeReferencedByPolicy(ctx, scope)
	if err != nil {
		return false, err
	}

	return helpers.ReconcileFinalizers(ctx, r.Client, scope, []helpers.FinalizerUpdate{
		{Name: CustomScopeFinalizer, ShouldAdd: true},
		{Name: ClaimMappingPolicyScopeFinalizer, ShouldAdd: referenced},
	})
}

// isScopeReferencedByPolicy reports whether a policy for the scope's instance releases claims
// with its key. Keys are per instance, so policies for other instances don't count, and a scope
// whose instance can't be selected can't be deleted from Pocket-ID, so it has nothing to protect.
func (r *Reconciler) isScopeReferencedByPolicy(ctx context.Context, scope *pocketidinternalv1alpha1.PocketIDCustomScope) (bool, error) {
	instance, err := common.SelectInstance(ctx, r.Client, scope.Spec.InstanceSelector)
	if err != nil {
		return false, nil
	}

	policies := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicyList{}
	if err := r.List(ctx, policies, client.MatchingFields{common.ClaimMappingPolicyScopeIndexKey: scope.Spec.Key}); err != nil {
		return false, err
	}
	for i := range policies.Items {
		if common.SelectsInstance(ctx, r.Client, policies.Items[i].Spec.InstanceSelector, instance) {
			return true, nil
		}
	}
	return false, nil
}

func (r *Reconciler) ReconcileDelete(ctx context.Context, scope *pocketidinternalv1alpha1.PocketIDCustomScope) (ctrl.Result, error) {
	r.EnsureClient(r.Client)
	referenced, err := r.isScopeReferencedByPolicy(ctx, scope)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to check PocketIDClaimMappingPolicy references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referenced {
		logf.FromContext(ctx).Info("Custom scope is referenced by PocketIDClaimMappingPolicy, blocking deletion", "scope", scope.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDClaimMappingPolicy")
		if _, err := helpers.EnsureFinalizer(ctx, r.Client, scope, ClaimMappingPolicyScopeFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if controllerutil.ContainsFinalizer(scope, ClaimMappingPolicyScopeFinalizer) {
		if err := helpers.RemoveFinalizers(ctx, r.Client, scope, ClaimMappingPolicyScopeFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	result, err := r.ReconcileDeleteWithPocketID(
		ctx,
		scope,
		scope.Status.ScopeID,
		scope.Spec.InstanceSelector,
		CustomScopeFinalizer,
		func(ctx context.Context, apiClient *pocketid.Client, id string) error {
			if err := pid.Check(apiClient.DeleteCustomOIDCScope(ctx, id)); err != nil {
				return err
			}
			metrics.ResourceOperations.WithLabelValues("PocketIDCustomScope", "deleted").Inc()
			return nil
		},
	)
	// Pocket-ID refuses to delete a scope a policy made outside this cluster still uses.
	if pocketid.IsCustomScopeInUseError(err) {
		logf.FromContext(ctx).Info("Custom scope is used by a claim mapping policy in Pocket-ID, blocking deletion", "scope", scope.Name, "error", err.Error())
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionTrue, "DeletionBlocked", fmt.Sprintf("Deletion is blocked: %s", err))
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if err == nil && result == (ctrl.Result{}) {
		metrics.DeleteReadinessGauge("PocketIDCustomScope", scope.Namespace, scope.Name)
	}
	return result, err
}

// requestsForPolicy enqueues the scopes whose reference finalizer may need to change when a
// policy's mappings change: the scopes it releases claims with now, and those still carrying
// the finalizer, since the policy's old mappings are invisible here.
func (r *Reconciler) requestsForPolicy(ctx context.Context, obj client.Object) []reconcile.Request {
	policy, ok := obj.(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy)
	if !ok {
		return nil
	}

	scopes := &pocketidinternalv1alpha1.PocketIDCustomScopeList{}
	if err := r.List(ctx, scopes); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list PocketIDCustomScopes for claim mapping policy mapping")
		return nil
	}

	keys := helpers.ClaimMappingPolicyScopes(policy)
	var requests []reconcile.Request
	for i := range scopes.Items {
		scope := &scopes.Items[i]
		if slices.Contains(keys, scope.Spec.Key) || controllerutil.ContainsFinalizer(scope, ClaimMappingPolicyScopeFinalizer) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(scope)})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDCustomScope{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(
			&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForPolicy),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Named("pocketidcustomscope").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}
