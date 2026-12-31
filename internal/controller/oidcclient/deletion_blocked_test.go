package oidcclient

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
)

// An OIDC client whose deletion is blocked still exists in Pocket-ID, so it must
// report Ready or the user groups and APIs referencing it stop reconciling.
func TestReconcileDelete_BlockedOIDCClientBecomesReady(t *testing.T) {
	ref := pocketidinternalv1alpha1.NamespacedOIDCClientReference{Name: "blocked-client"}
	objectMeta := metav1.ObjectMeta{Name: "referrer", Namespace: "default"}
	for kind, referrer := range map[string]client.Object{
		"PocketIDUserGroup": &pocketidinternalv1alpha1.PocketIDUserGroup{ObjectMeta: objectMeta, Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidinternalv1alpha1.NamespacedOIDCClientReference{ref},
		}},
		"PocketIDAPI": &pocketidinternalv1alpha1.PocketIDAPI{ObjectMeta: objectMeta, Spec: pocketidinternalv1alpha1.PocketIDAPISpec{
			TokenExchange: &pocketidinternalv1alpha1.APITokenExchange{ClientRef: &ref},
		}},
	} {
		t.Run(kind, func(t *testing.T) { testBlockedOIDCClientBecomesReady(t, referrer) })
	}
}

func testBlockedOIDCClientBecomesReady(t *testing.T, referrer client.Object) {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "blocked-client",
			Namespace:         "default",
			Finalizers:        []string{oidcClientFinalizer},
			DeletionTimestamp: &now,
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
			ClientID: "client-id",
			Conditions: []metav1.Condition{{
				Type:               "Ready",
				Status:             metav1.ConditionFalse,
				Reason:             "InstanceNotReady",
				LastTransitionTime: now,
			}},
		},
	}
	c := commontest.NewClientBuilder(scheme).
		WithObjects(oidcClient, referrer).
		WithStatusSubresource(oidcClient).
		Build()

	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: c, APIReader: c}}
	result, err := r.ReconcileDelete(context.Background(), oidcClient)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected requeue while blocked, got %s", result.RequeueAfter)
	}

	updated := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: oidcClient.Name, Namespace: oidcClient.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated OIDC client: %v", err)
	}
	ready := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready=True while deletion is blocked, got %+v", ready)
	}
	if ready.Reason != "DeletionBlocked" {
		t.Fatalf("expected reason DeletionBlocked, got %q", ready.Reason)
	}
}
