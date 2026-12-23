package usergroup

import (
	"context"
	"net/http"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/event"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

const testNamespace = "default"

func TestReconcileDelete_RemoveFinalizerWhenNoInstance(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "delete-no-instance-group",
			Namespace:  testNamespace,
			Finalizers: []string{UserGroupFinalizer},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{
			GroupID: "group-id",
		},
	}

	fakeClient := commontest.NewClientBuilder(scheme).
		WithObjects(group).
		Build()

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient}}
	_, err := reconciler.ReconcileDelete(ctx, group)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	updated := &pocketidinternalv1alpha1.PocketIDUserGroup{}
	if err := fakeClient.Get(ctx, types.NamespacedName{Name: group.Name, Namespace: group.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated group: %v", err)
	}

	for _, f := range updated.Finalizers {
		if f == UserGroupFinalizer {
			t.Error("expected UserGroupFinalizer to be removed")
		}
	}
}

func TestReconcileDelete_KeepFinalizerWhenAPIClientNotReady(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "delete-instance",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "delete-api-client-error-group",
			Namespace:  testNamespace,
			Finalizers: []string{UserGroupFinalizer},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{
			GroupID: "group-id",
		},
	}

	fakeClient := commontest.NewClientBuilder(scheme).
		WithObjects(instance, group).
		Build()

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient}}
	_, err := reconciler.ReconcileDelete(ctx, group)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	updated := &pocketidinternalv1alpha1.PocketIDUserGroup{}
	if err := fakeClient.Get(ctx, types.NamespacedName{Name: group.Name, Namespace: group.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated group: %v", err)
	}

	found := slices.Contains(updated.Finalizers, UserGroupFinalizer)
	if !found {
		t.Error("expected UserGroupFinalizer to be kept")
	}
}

// Pocket-ID refuses to delete a group LDAP owns, so the CR lets go of it instead.
func TestReconcileDelete_ReleasesLDAPGroup(t *testing.T) {
	ctx := context.Background()
	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "ldap-group", Namespace: testNamespace, Finalizers: []string{UserGroupFinalizer}},
		Status:     pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "group-id"},
	}
	refuse := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pocketidtest.WriteJSON(w, http.StatusForbidden, pocketidtest.Problem(pid.CodeLdapUserGroupUpdate, ""))
	})
	fakeClient := commontest.NewClientBuilder(testScheme()).
		WithObjects(append(externalInstance(t, refuse), group)...).
		Build()

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if _, err := reconciler.ReconcileDelete(ctx, group); err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	updated := &pocketidinternalv1alpha1.PocketIDUserGroup{}
	if err := fakeClient.Get(ctx, types.NamespacedName{Name: group.Name, Namespace: group.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated group: %v", err)
	}
	if slices.Contains(updated.Finalizers, UserGroupFinalizer) {
		t.Error("expected UserGroupFinalizer to be removed")
	}
}

func TestUserPredicate(t *testing.T) {
	user := func(mutate func(*pocketidinternalv1alpha1.PocketIDUser)) *pocketidinternalv1alpha1.PocketIDUser {
		u := &pocketidinternalv1alpha1.PocketIDUser{}
		u.Generation = 1
		u.Status.UserID = "id"
		u.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}
		if mutate != nil {
			mutate(u)
		}
		return u
	}

	notReady := func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Status.Conditions[0].Status = metav1.ConditionFalse }
	tests := []struct {
		name     string
		old, new func(*pocketidinternalv1alpha1.PocketIDUser)
		want     bool
	}{
		{"userID changed", nil, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Status.UserID = "other" }, true},
		{"became ready", notReady, nil, true},
		{"became not ready", nil, notReady, false},
		{"userID cleared", nil, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Status.UserID = "" }, false},
		{"spec changed", nil, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Generation = 2 }, false},
		{"other status changed", nil, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Status.IsAdmin = true }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := userPredicate().Update(event.UpdateEvent{ObjectOld: user(tc.old), ObjectNew: user(tc.new)}); got != tc.want {
				t.Errorf("Update() = %v, want %v", got, tc.want)
			}
		})
	}
	if userPredicate().Create(event.CreateEvent{Object: user(nil)}) {
		t.Error("Create() = true, want false")
	}
}

func TestOIDCClientPredicate(t *testing.T) {
	oidcClient := func(mutate func(*pocketidinternalv1alpha1.PocketIDOIDCClient)) *pocketidinternalv1alpha1.PocketIDOIDCClient {
		c := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
		c.Generation = 1
		c.Status.ClientID = "id"
		c.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}
		if mutate != nil {
			mutate(c)
		}
		return c
	}

	notReady := func(c *pocketidinternalv1alpha1.PocketIDOIDCClient) {
		c.Status.Conditions[0].Status = metav1.ConditionFalse
	}
	tests := []struct {
		name     string
		old, new func(*pocketidinternalv1alpha1.PocketIDOIDCClient)
		want     bool
	}{
		{"spec changed", nil, func(c *pocketidinternalv1alpha1.PocketIDOIDCClient) { c.Generation = 2 }, false},
		{"became ready", notReady, nil, true},
		{"got a clientID", func(c *pocketidinternalv1alpha1.PocketIDOIDCClient) { c.Status.ClientID = "" }, nil, true},
		{"became not ready", nil, notReady, false},
		{"allowed groups changed", nil, func(c *pocketidinternalv1alpha1.PocketIDOIDCClient) { c.Status.AllowedUserGroupIDs = []string{"g"} }, false},
		{"other status changed", nil, func(c *pocketidinternalv1alpha1.PocketIDOIDCClient) { c.Status.Name = "other" }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := oidcClientPredicate().Update(event.UpdateEvent{ObjectOld: oidcClient(tc.old), ObjectNew: oidcClient(tc.new)}); got != tc.want {
				t.Errorf("Update() = %v, want %v", got, tc.want)
			}
		})
	}
	if oidcClientPredicate().Create(event.CreateEvent{Object: oidcClient(nil)}) {
		t.Error("Create() = true, want false")
	}
}
