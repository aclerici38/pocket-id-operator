package customscope

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
)

// A scope a policy still releases claims with stays Ready while its deletion is blocked,
// since it still exists in Pocket-ID.
func TestReconcileDelete_BlockedScopeBecomesReady(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "instance", Namespace: "default", UID: "instance"},
	}
	scope := &pocketidinternalv1alpha1.PocketIDCustomScope{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "blocked-scope",
			Namespace:         "default",
			Finalizers:        []string{CustomScopeFinalizer, ClaimMappingPolicyScopeFinalizer},
			DeletionTimestamp: &now,
		},
		Spec: pocketidinternalv1alpha1.PocketIDCustomScopeSpec{Key: "read:orders"},
		Status: pocketidinternalv1alpha1.PocketIDCustomScopeStatus{
			ScopeID: "scope-id",
			Conditions: []metav1.Condition{{
				Type:               "Ready",
				Status:             metav1.ConditionFalse,
				Reason:             "InstanceNotReady",
				LastTransitionTime: now,
			}},
		},
	}
	policy := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "policy", Namespace: "default"},
		Spec: pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{
			ClaimMappings: []pocketidinternalv1alpha1.ClaimMapping{{ClaimName: "c", Scopes: []string{"read:orders"}}},
		},
	}

	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(instance, scope, policy).
		WithStatusSubresource(scope).
		WithIndex(&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}, common.ClaimMappingPolicyScopeIndexKey, func(o client.Object) []string {
			return helpers.ClaimMappingPolicyScopes(o.(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy))
		}).
		Build()

	r := &Reconciler{Client: c, APIReader: c, Scheme: scheme}
	result, err := r.ReconcileDelete(context.Background(), scope)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected requeue while blocked, got %s", result.RequeueAfter)
	}

	updated := &pocketidinternalv1alpha1.PocketIDCustomScope{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(scope), updated); err != nil {
		t.Fatalf("failed to get updated scope: %v", err)
	}
	ready := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != "DeletionBlocked" {
		t.Fatalf("expected Ready=True with reason DeletionBlocked, got %+v", ready)
	}
}
