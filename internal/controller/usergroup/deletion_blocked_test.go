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

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
)

func TestReconcileDelete_ReferencedGroupReadiness(t *testing.T) {
	for _, tc := range []struct {
		name, boundUID string
		status         metav1.ConditionStatus
		reason         string
	}{
		{"legacy unbound group", "", metav1.ConditionTrue, "DeletionBlocked"},
		{"matching instance", "selected", metav1.ConditionTrue, "DeletionBlocked"},
		{"replaced instance", "original", metav1.ConditionFalse, "InstanceBindingMismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
					GroupID:     "group-id",
					InstanceUID: tc.boundUID,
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
				WithObjects(group, oidcClient, &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{Name: "instance", Namespace: "default", UID: "selected"},
				}).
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
			if ready == nil || ready.Status != tc.status || ready.Reason != tc.reason {
				t.Fatalf("expected Ready=%s (%s), got %+v", tc.status, tc.reason, ready)
			}
			if updated.Status.InstanceUID != tc.boundUID {
				t.Fatalf("binding changed to %q", updated.Status.InstanceUID)
			}
			if !slices.Contains(updated.Finalizers, UserGroupFinalizer) {
				t.Fatalf("expected finalizer to remain while blocked, got %v", updated.Finalizers)
			}
		})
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
