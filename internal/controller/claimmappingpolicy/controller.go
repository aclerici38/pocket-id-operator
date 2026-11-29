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

package claimmappingpolicy

import (
	"context"
	"fmt"
	"slices"
	"strings"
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
	"github.com/oapi-codegen/nullable"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

const (
	// ClaimMappingPolicyFinalizer ensures the policy is deleted from Pocket-ID before the CR is removed.
	ClaimMappingPolicyFinalizer = "pocketid.internal/claim-mapping-policy-finalizer"
	// OIDCClientClaimMappingPolicyFinalizer blocks deletion while an OIDC client still uses this policy,
	// since Pocket-ID would silently move the client to the default policy.
	OIDCClientClaimMappingPolicyFinalizer = "pocketid.internal/oidc-client-claim-mapping-policy-finalizer"
)

// Reconciler reconciles a PocketIDClaimMappingPolicy object
type Reconciler struct {
	client.Client
	common.BaseReconciler
	APIReader client.Reader
	Scheme    *runtime.Scheme
}

// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidclaimmappingpolicies/finalizers,verbs=update
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidinstances,verbs=get;list;watch
// +kubebuilder:rbac:groups=pocketid.internal,resources=pocketidoidcclients,verbs=get;list;watch

func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	r.EnsureClient(r.Client)

	policy := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		if client.IgnoreNotFound(err) == nil {
			metrics.DeleteReadinessGauge("PocketIDClaimMappingPolicy", req.Namespace, req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	log.V(1).Info("Reconciling PocketIDClaimMappingPolicy", "name", policy.Name)

	if !policy.DeletionTimestamp.IsZero() {
		return r.ReconcileDelete(ctx, policy)
	}

	updatedFinalizers, err := r.reconcileFinalizers(ctx, policy)
	if err != nil {
		log.Error(err, "Failed to reconcile claim mapping policy finalizers")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if updatedFinalizers {
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	instance, err := common.SelectInstance(ctx, r.Client, policy.Spec.InstanceSelector)
	if err != nil {
		log.Error(err, "Failed to select PocketIDInstance")
		_ = r.SetReadyCondition(ctx, policy, metav1.ConditionFalse, "InstanceSelectionError", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	// Pocket-ID keeps a single default, so two policies claiming it would take it from each
	// other on every reconcile. Neither is written until only one claims it.
	if err := r.checkDefaultConflict(ctx, policy, instance); err != nil {
		log.Error(err, "Claim mapping policy default conflict")
		_ = r.SetReadyCondition(ctx, policy, metav1.ConditionFalse, "DefaultConflict", err.Error())
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if validationResult := r.ValidateInstanceReady(ctx, policy, instance); validationResult.ShouldRequeue {
		return ctrl.Result{RequeueAfter: validationResult.RequeueAfter}, validationResult.Error
	}

	apiClient, result, err := r.GetAPIClientOrRequeue(ctx, policy, instance)
	if result != nil {
		return *result, err
	}

	input, err := policyInput(ctx, policy, apiClient)
	if err != nil {
		log.Error(err, "Failed to build claim mapping policy")
		_ = r.SetReadyCondition(ctx, policy, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	// No policy ID yet, create or adopt.
	if policy.Status.PolicyID == "" {
		if err := r.createOrAdoptPolicy(ctx, policy, apiClient, input); err != nil {
			log.Error(err, "Failed to create or adopt claim mapping policy")
			_ = r.SetReadyCondition(ctx, policy, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
			return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
		}
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	current, err := pid.Decode[pid.OIDCClaimMappingPolicyDto](apiClient.UpdateOIDCClaimMappingPolicy(ctx, policy.Status.PolicyID, input))
	if err != nil {
		if pocketid.IsNotFoundError(err) {
			log.Info("Claim mapping policy was deleted externally, will recreate", "policyID", policy.Status.PolicyID)
			metrics.ExternalDeletions.WithLabelValues("PocketIDClaimMappingPolicy").Inc()
			if err := r.ClearStatusField(ctx, policy, func() { policy.Status.PolicyID = "" }); err != nil {
				return ctrl.Result{}, err
			}
			return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
		}
		log.Error(err, "Failed to update claim mapping policy")
		_ = r.SetReadyCondition(ctx, policy, metav1.ConditionFalse, common.ErrorReason(err, "ReconcileError"), err.Error())
		return ctrl.Result{RequeueAfter: common.RequeueAfterFor(err)}, nil
	}

	base := policy.DeepCopy()
	policy.Status.Name = current.Name
	policy.Status.IsDefault = current.IsDefault
	policy.Status.CreatedAt = current.CreatedAt.Format(time.RFC3339)
	if err := common.PatchStatus(ctx, r.Client, policy, base); err != nil {
		log.Error(err, "Failed to update claim mapping policy status")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	_ = r.SetReadyCondition(ctx, policy, metav1.ConditionTrue, "Reconciled", "Claim mapping policy is in sync")

	return common.ApplyResync(ctrl.Result{}), nil
}

// checkDefaultConflict fails when another policy for the same instance also sets isDefault.
func (r *Reconciler) checkDefaultConflict(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy, instance *pocketidinternalv1alpha1.PocketIDInstance) error {
	if !policy.Spec.IsDefault {
		return nil
	}

	policies := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicyList{}
	if err := r.List(ctx, policies); err != nil {
		return fmt.Errorf("list claim mapping policies: %w", err)
	}

	var conflicts []string
	for i := range policies.Items {
		other := &policies.Items[i]
		if other.UID == policy.UID || !other.Spec.IsDefault || !other.DeletionTimestamp.IsZero() {
			continue
		}
		if common.SelectsInstance(ctx, r.Client, other.Spec.InstanceSelector, instance) {
			conflicts = append(conflicts, client.ObjectKeyFromObject(other).String())
		}
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("isDefault is also set on %s, but only one policy per instance can be the default", strings.Join(conflicts, ", "))
	}
	return nil
}

// createOrAdoptPolicy adopts the one policy Pocket-ID has under the policy's name, or creates
// it. Names aren't unique in Pocket-ID, so several matches are an error rather than a guess.
func (r *Reconciler) createOrAdoptPolicy(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy, apiClient *pocketid.Client, input pid.OIDCClaimMappingPolicyInputDto) error {
	log := logf.FromContext(ctx)
	name := policyName(policy)

	// The built-in policy is read-only, so a spec claiming its name gets a policy of its own.
	matches, err := helpers.ClaimMappingPolicyIDsNamed(ctx, apiClient, name)
	if err != nil {
		return err
	}
	matches = slices.DeleteFunc(matches, func(id string) bool { return id == pocketid.BuiltInClaimMappingPolicyID })

	var id string
	switch len(matches) {
	case 0:
		created, err := pid.Decode[pid.OIDCClaimMappingPolicyDto](apiClient.CreateOIDCClaimMappingPolicy(ctx, input))
		if err != nil {
			return fmt.Errorf("create claim mapping policy: %w", err)
		}
		id = created.ID
		metrics.ResourceOperations.WithLabelValues("PocketIDClaimMappingPolicy", "created").Inc()
	case 1:
		id = matches[0]
		log.Info("Adopting existing claim mapping policy", "name", name, "policyID", id)
		metrics.ResourceOperations.WithLabelValues("PocketIDClaimMappingPolicy", "adopted").Inc()
	default:
		return fmt.Errorf("%d claim mapping policies are named %q, so none can be adopted", len(matches), name)
	}

	base := policy.DeepCopy()
	policy.Status.PolicyID = id
	return common.PatchStatus(ctx, r.Client, policy, base)
}

// policyName returns the Pocket-ID name for the policy: spec.name if set, else metadata.name.
func policyName(policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) string {
	if policy.Spec.Name != "" {
		return policy.Spec.Name
	}
	return policy.Name
}

// policyInput returns the policy to write: its own mappings and, with inheritBuiltIn, the
// built-in policy's mappings for every claim it doesn't map itself.
func policyInput(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy, apiClient *pocketid.Client) (pid.OIDCClaimMappingPolicyInputDto, error) {
	mappings := []pid.OIDCClaimMappingInputDto{}
	if policy.Spec.InheritBuiltIn {
		builtIn, err := pid.Decode[pid.OIDCClaimMappingPolicyDto](apiClient.GetOIDCClaimMappingPolicy(ctx, pocketid.BuiltInClaimMappingPolicyID))
		if err != nil {
			return pid.OIDCClaimMappingPolicyInputDto{}, fmt.Errorf("get built-in claim mapping policy: %w", err)
		}
		for _, m := range builtIn.ClaimMappings {
			if slices.ContainsFunc(policy.Spec.ClaimMappings, func(own pocketidinternalv1alpha1.ClaimMapping) bool { return own.ClaimName == m.ClaimName }) {
				continue
			}
			mappings = append(mappings, pid.OIDCClaimMappingInputDto{
				ClaimName:   m.ClaimName,
				SourceType:  pid.OIDCClaimMappingInputDtoSourceType(m.SourceType),
				SourceValue: m.SourceValue,
				Scope:       &m.Scope,
				AccessToken: &m.AccessToken,
				IDToken:     &m.IDToken,
				UserInfo:    &m.UserInfo,
			})
		}
	}

	for _, m := range policy.Spec.ClaimMappings {
		mappings = append(mappings, pid.OIDCClaimMappingInputDto{
			ClaimName:   m.ClaimName,
			SourceType:  pid.OIDCClaimMappingInputDtoSourceType(m.SourceType),
			SourceValue: m.SourceValue,
			Scope:       &m.Scopes,
			AccessToken: &m.AccessToken,
			IDToken:     &m.IDToken,
			UserInfo:    &m.UserInfo,
		})
	}
	return pid.OIDCClaimMappingPolicyInputDto{
		Name:          policyName(policy),
		IsDefault:     &policy.Spec.IsDefault,
		ClaimMappings: nullable.NewNullableWithValue(mappings),
	}, nil
}

func (r *Reconciler) reconcileFinalizers(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) (bool, error) {
	referenced, err := r.isPolicyReferencedByOIDCClient(ctx, policy)
	if err != nil {
		return false, err
	}

	return helpers.ReconcileFinalizers(ctx, r.Client, policy, []helpers.FinalizerUpdate{
		{Name: ClaimMappingPolicyFinalizer, ShouldAdd: true},
		{Name: OIDCClientClaimMappingPolicyFinalizer, ShouldAdd: referenced},
	})
}

func (r *Reconciler) isPolicyReferencedByOIDCClient(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) (bool, error) {
	key := client.ObjectKeyFromObject(policy)
	return common.IsReferencedByList(
		ctx,
		r.Client,
		common.OIDCClientClaimMappingPolicyIndexKey,
		key.String(),
		&pocketidinternalv1alpha1.PocketIDOIDCClientList{},
		func(item client.Object) bool {
			ref, ok := helpers.ClaimMappingPolicyRef(item.(*pocketidinternalv1alpha1.PocketIDOIDCClient))
			return ok && ref == key
		},
	)
}

func (r *Reconciler) ReconcileDelete(ctx context.Context, policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) (ctrl.Result, error) {
	r.EnsureClient(r.Client)
	referenced, err := r.isPolicyReferencedByOIDCClient(ctx, policy)
	if err != nil {
		logf.FromContext(ctx).Error(err, "Failed to check PocketIDOIDCClient references")
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}
	if referenced {
		logf.FromContext(ctx).Info("Claim mapping policy is referenced by PocketIDOIDCClient, blocking deletion", "policy", policy.Name)
		// The resource still exists in Pocket-ID, so it must stay Ready for dependents to resolve it.
		_ = r.SetReadyCondition(ctx, policy, metav1.ConditionTrue, "DeletionBlocked", "Deletion is blocked while referenced by a PocketIDOIDCClient")
		if _, err := helpers.EnsureFinalizer(ctx, r.Client, policy, OIDCClientClaimMappingPolicyFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.Requeue}, nil
	}

	if controllerutil.ContainsFinalizer(policy, OIDCClientClaimMappingPolicyFinalizer) {
		if err := helpers.RemoveFinalizers(ctx, r.Client, policy, OIDCClientClaimMappingPolicyFinalizer); err != nil {
			return ctrl.Result{}, err
		}
		return ctrl.Result{RequeueAfter: common.RequeueImmediate}, nil
	}

	result, err := r.ReconcileDeleteWithPocketID(
		ctx,
		policy,
		policy.Status.PolicyID,
		policy.Spec.InstanceSelector,
		ClaimMappingPolicyFinalizer,
		func(ctx context.Context, apiClient *pocketid.Client, id string) error {
			if err := pid.Check(apiClient.DeleteOIDCClaimMappingPolicy(ctx, id)); err != nil {
				return err
			}
			metrics.ResourceOperations.WithLabelValues("PocketIDClaimMappingPolicy", "deleted").Inc()
			return nil
		},
	)
	if err == nil && result == (ctrl.Result{}) {
		metrics.DeleteReadinessGauge("PocketIDClaimMappingPolicy", policy.Namespace, policy.Name)
	}
	return result, err
}

// requestsForOIDCClient enqueues the policy the client references, so its reference finalizer
// is added, and the policies still carrying that finalizer, since a dropped reference is
// invisible here.
func (r *Reconciler) requestsForOIDCClient(ctx context.Context, obj client.Object) []reconcile.Request {
	oidcClient, ok := obj.(*pocketidinternalv1alpha1.PocketIDOIDCClient)
	if !ok {
		return nil
	}
	ref, referenced := helpers.ClaimMappingPolicyRef(oidcClient)
	return r.requestPolicies(ctx, func(policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) bool {
		return (referenced && client.ObjectKeyFromObject(policy) == ref) ||
			controllerutil.ContainsFinalizer(policy, OIDCClientClaimMappingPolicyFinalizer)
	})
}

// requestsForDefaultPeers enqueues the other policies setting isDefault when one more does, so
// all of them report the conflict.
func (r *Reconciler) requestsForDefaultPeers(ctx context.Context, obj client.Object) []reconcile.Request {
	changed, ok := obj.(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy)
	if !ok || !changed.Spec.IsDefault {
		return nil
	}
	return r.requestPolicies(ctx, func(policy *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) bool {
		return policy.Spec.IsDefault && policy.UID != changed.UID
	})
}

func (r *Reconciler) requestPolicies(ctx context.Context, match func(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy) bool) []reconcile.Request {
	policies := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicyList{}
	if err := r.List(ctx, policies); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list PocketIDClaimMappingPolicies")
		return nil
	}
	var requests []reconcile.Request
	for i := range policies.Items {
		if match(&policies.Items[i]) {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&policies.Items[i])})
		}
	}
	return requests
}

// SetupWithManager sets up the controller with the Manager.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(context.Background(), &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}, common.ClaimMappingPolicyScopeIndexKey, func(raw client.Object) []string {
		return helpers.ClaimMappingPolicyScopes(raw.(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy))
	}); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(
			&pocketidinternalv1alpha1.PocketIDOIDCClient{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForOIDCClient),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Watches(
			&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{},
			handler.EnqueueRequestsFromMapFunc(r.requestsForDefaultPeers),
			builder.WithPredicates(predicate.GenerationChangedPredicate{}),
		).
		Named("pocketidclaimmappingpolicy").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(r)
}
