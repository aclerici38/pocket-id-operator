package claimmappingpolicy

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
)

// A policy an OIDC client still references stays Ready while its deletion is blocked, since
// it still exists in Pocket-ID and the client resolves it from its status.
func TestReconcileDelete_BlockedPolicyBecomesReady(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	policy := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "blocked-policy",
			Namespace:         "default",
			Finalizers:        []string{ClaimMappingPolicyFinalizer},
			DeletionTimestamp: &now,
		},
		Status: pocketidinternalv1alpha1.PocketIDClaimMappingPolicyStatus{
			PolicyID: "policy-id",
			Conditions: []metav1.Condition{{
				Type:               "Ready",
				Status:             metav1.ConditionFalse,
				Reason:             "InstanceNotReady",
				LastTransitionTime: now,
			}},
		},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client", Namespace: "default"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			ClaimMappingPolicyRef: &pocketidinternalv1alpha1.NamespacedClaimMappingPolicyReference{Name: policy.Name},
		},
	}

	c := commontest.NewClientBuilder(scheme).
		WithObjects(policy, oidcClient).
		WithStatusSubresource(policy).
		Build()

	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: c, APIReader: c}}
	result, err := r.ReconcileDelete(context.Background(), policy)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected requeue while blocked, got %s", result.RequeueAfter)
	}

	updated := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(policy), updated); err != nil {
		t.Fatalf("failed to get updated policy: %v", err)
	}
	ready := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != "DeletionBlocked" {
		t.Fatalf("expected Ready=True with reason DeletionBlocked, got %+v", ready)
	}
}
