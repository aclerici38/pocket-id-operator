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
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	// CustomScopeFinalizer ensures the scope is deleted from Pocket-ID before the CR is removed.
	CustomScopeFinalizer = "pocketid.internal/custom-scope-finalizer"
)

// Reconciler reconciles a PocketIDCustomScope object
type Reconciler struct {
	common.BaseReconciler
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidcustomscopes/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies,verbs=get;list;watch

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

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

	if err := common.AddFinalizer(ctx, r.Client, scope, CustomScopeFinalizer); err != nil {
		log.Error(err, "Failed to add custom scope finalizer")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, scope.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if !r.ValidateInstanceReady(ctx, scope, instance) {
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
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

	input := scopeInput(scope)
	current, err := pid.Decode[pid.CustomScopeDto](apiClient.PatchCustomOIDCScope(ctx, scope.Status.ScopeID, pid.PatchCustomOIDCScopeJSONRequestBody{
		Name: &input.Name, Description: &input.Description, Icon: input.Icon,
	}))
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
	created, _, err := common.CreateOrAdopt(ctx, "PocketIDCustomScope", key,
		func() (*pid.CustomScopeDto, error) {
			return pid.Decode[*pid.CustomScopeDto](apiClient.CreateCustomOIDCScope(ctx, scopeInput(scope)))
		},
		func() (*pid.CustomScopeDto, error) {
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
	)
	if err != nil {
		return err
	}

	if err := common.CheckUnmanaged(ctx, r.Client, &pocketidinternalv1alpha1.PocketIDCustomScopeList{}, scope, scope.Spec.InstanceSelector, created.ID,
		func(o client.Object) (string, *metav1.LabelSelector) {
			other := o.(*pocketidinternalv1alpha1.PocketIDCustomScope)
			return other.Status.ScopeID, other.Spec.InstanceSelector
		}); err != nil {
		return err
	}
	base := scope.DeepCopy()
	scope.Status.ScopeID = created.ID
	return common.PatchStatus(ctx, r.Client, scope, base)
}

func scopeInput(scope *pocketidinternalv1alpha1.PocketIDCustomScope) pid.CustomScopeInputDto {
	name := scope.Spec.Name
	if name == "" {
		name = scope.Name
	}
	return pid.CustomScopeInputDto{Key: scope.Spec.Key, Name: name, Description: scope.Spec.Description, Icon: &scope.Spec.Icon}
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
	referenced, err := r.isScopeReferencedByPolicy(ctx, scope)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to check PocketIDClaimMappingPolicy references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referenced {
		logf.FromContext(ctx).Info("Custom scope is referenced by PocketIDClaimMappingPolicy, blocking deletion", "scope", scope.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDClaimMappingPolicy")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	result, err := r.ReconcileDeleteWithPocketID(
		ctx,
		scope,
		scope.Status.ScopeID,
		scope.Spec.InstanceSelector,
		[]string{CustomScopeFinalizer},
		func(ctx context.Context, apiClient *pocketid.Client, id string) error {
			if err := pid.Check(apiClient.DeleteCustomOIDCScope(ctx, id)); err != nil {
				return err
			}
			metrics.ResourceOperations.WithLabelValues("PocketIDCustomScope", "deleted").Inc()
			return nil
		},
	)
	// Pocket-ID refuses to delete a scope a policy made outside this cluster still uses. Nothing
	// watched changes when that policy goes, so retry on the resync rather than calling every 5s.
	if pocketid.IsCustomScopeInUseError(err) {
		logf.FromContext(ctx).Info("Custom scope is used by a claim mapping policy in Pocket-ID, blocking deletion", "scope", scope.Name, "error", err.Error())
		_ = r.SetReadyCondition(ctx, scope, metav1.ConditionTrue, "DeletionBlocked", fmt.Sprintf("Deletion is blocked: %s", err))
		return common.ApplyResync(ctrl.Result{}), nil
	}
	if err == nil && result == (ctrl.Result{}) {
		metrics.DeleteReadinessGauge("PocketIDCustomScope", scope.Namespace, scope.Name)
	}
	return result, err
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDCustomScope{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&pocketidinternalv1alpha1.PocketIDInstance{}, common.EnqueueInstanceDependents(r.Client, &pocketidinternalv1alpha1.PocketIDCustomScopeList{}),
			builder.WithPredicates(common.InstanceBecameUsable())).
		Named("pocketidcustomscope").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}
