package usergroup

import (
	"context"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
)

// A group whose deletion is blocked still exists in Pocket-ID, so it must report
// Ready. Regression: the blocked branch used to return without touching status,
// freezing a stale Ready=False and breaking every OIDC client that referenced it.
func TestReconcileDelete_BlockedGroupBecomesReady(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "blocked-group",
			Namespace:         "default",
			Finalizers:        []string{UserGroupFinalizer},
			DeletionTimestamp: &now,
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{
			GroupID: "group-id",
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
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{Name: group.Name, Namespace: group.Namespace},
			},
		},
	}

	c := commontest.NewClientBuilder(scheme).
		WithObjects(group, oidcClient).
		WithStatusSubresource(group).
		Build()

	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: c, APIReader: c}}
	result, err := r.ReconcileDelete(context.Background(), group)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected requeue while blocked, got %s", result.RequeueAfter)
	}

	updated := &pocketidinternalv1alpha1.PocketIDUserGroup{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: group.Name, Namespace: group.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated group: %v", err)
	}
	ready := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
	if ready == nil || ready.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready=True while deletion is blocked, got %+v", ready)
	}
	if ready.Reason != "DeletionBlocked" {
		t.Fatalf("expected reason DeletionBlocked, got %q", ready.Reason)
	}
	if !slices.Contains(updated.Finalizers, UserGroupFinalizer) {
		t.Fatalf("expected finalizer to remain while blocked, got %v", updated.Finalizers)
	}

	// Only the deleting group is enqueued, not every group the client allows.
	oidcClient.Spec.AllowedUserGroups = append(oidcClient.Spec.AllowedUserGroups, pocketidinternalv1alpha1.NamespacedUserGroupReference{Name: "live-group"})
	if err := c.Create(context.Background(), &pocketidinternalv1alpha1.PocketIDUserGroup{ObjectMeta: metav1.ObjectMeta{Name: "live-group", Namespace: "default"}}); err != nil {
		t.Fatalf("failed to create live group: %v", err)
	}
	if got, want := r.requestsForOIDCClient(context.Background(), oidcClient), []reconcile.Request{{NamespacedName: types.NamespacedName{Name: group.Name, Namespace: group.Namespace}}}; !slices.Equal(got, want) {
		t.Fatalf("requestsForOIDCClient() = %v, want %v", got, want)
	}
}

// Once nothing references the group the delete must proceed rather than parking
// it on DeletionBlocked forever. A client being deleted doesn't count, or a client
// and group referencing each other would block each other's deletion forever.
func TestReconcileDelete_UnreferencedGroupIsNotBlocked(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "unreferenced-group",
			Namespace:         "default",
			Finalizers:        []string{UserGroupFinalizer, legacyOIDCClientRefFinalizer},
			DeletionTimestamp: &now,
		},
	}
	terminatingClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "terminating-client",
			Namespace:         "default",
			Finalizers:        []string{"pocketid.internal/oidc-client-finalizer"},
			DeletionTimestamp: &now,
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{{Name: group.Name}},
		},
	}

	c := commontest.NewClientBuilder(scheme).
		WithObjects(group, terminatingClient).
		WithStatusSubresource(group).
		Build()

	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: c, APIReader: c}}
	if _, err := r.ReconcileDelete(context.Background(), group); err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	// Both finalizers, including the legacy reference one, are removed, so the group is gone.
	err := c.Get(context.Background(), types.NamespacedName{Name: group.Name, Namespace: group.Namespace}, &pocketidinternalv1alpha1.PocketIDUserGroup{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected the unreferenced group to be deleted, got %v", err)
	}
}
