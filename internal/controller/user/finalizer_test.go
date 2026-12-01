package user

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

func TestReconcileUserFinalizers_AddsAuthFinalizer(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "auth-user",
			Namespace: "default",
		},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "instance",
			Namespace: "default",
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, instance).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	updated, err := reconciler.ReconcileUserFinalizers(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileUserFinalizers returned error: %v", err)
	}
	if !updated {
		t.Fatal("expected finalizers to be updated")
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err != nil {
		t.Fatalf("failed to get updated user: %v", err)
	}
	if !containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
		t.Fatalf("expected finalizer to be set, got %v", updatedUser.Finalizers)
	}
}

func TestReconcileUserFinalizers_AddsUserGroupFinalizer(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "group-user",
			Namespace: "default",
		},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "instance",
			Namespace: "default",
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{},
	}
	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "group",
			Namespace: "default",
		},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			Users: &pocketidinternalv1alpha1.UserGroupUsers{
				UserRefs: []pocketidinternalv1alpha1.NamespacedUserReference{
					{Name: user.Name, Namespace: user.Namespace},
				},
			},
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, instance, group).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	updated, err := reconciler.ReconcileUserFinalizers(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileUserFinalizers returned error: %v", err)
	}
	if !updated {
		t.Fatal("expected finalizers to be updated")
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err != nil {
		t.Fatalf("failed to get updated user: %v", err)
	}
	if !containsFinalizer(updatedUser.Finalizers, UserFinalizer) || !containsFinalizer(updatedUser.Finalizers, UserGroupUserFinalizer) {
		t.Fatalf("expected user and user-group finalizers to be set, got %v", updatedUser.Finalizers)
	}
}

func TestReconcileUserFinalizers_RemovesUserGroupFinalizerWhenUnreferenced(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "group-user-cleanup",
			Namespace:  "default",
			Finalizers: []string{UserFinalizer, UserGroupUserFinalizer},
		},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "instance",
			Namespace: "default",
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, instance).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	updated, err := reconciler.ReconcileUserFinalizers(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileUserFinalizers returned error: %v", err)
	}
	if !updated {
		t.Fatal("expected finalizers to be updated")
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err != nil {
		t.Fatalf("failed to get updated user: %v", err)
	}
	if containsFinalizer(updatedUser.Finalizers, UserGroupUserFinalizer) {
		t.Fatalf("expected user-group finalizer to be removed, got %v", updatedUser.Finalizers)
	}
}

func TestReconcileDelete_RemovesFinalizersWhenUnreferenced(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "auth-user",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
		},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "instance",
			Namespace: "default",
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, instance).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	if _, err := reconciler.ReconcileDelete(context.Background(), user); err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err == nil {
		if containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
			t.Fatalf("expected finalizers to be removed, got %v", updatedUser.Finalizers)
		}
	} else if !errors.IsNotFound(err) {
		t.Fatalf("failed to get updated user: %v", err)
	}
}

func TestReconcileDelete_BlocksWhenUserGroupReferences(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "group-referenced-user",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer, UserGroupUserFinalizer},
			DeletionTimestamp: &now,
		},
	}
	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "group",
			Namespace: "default",
		},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			Users: &pocketidinternalv1alpha1.UserGroupUsers{
				UserRefs: []pocketidinternalv1alpha1.NamespacedUserReference{
					{Name: user.Name, Namespace: user.Namespace},
				},
			},
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, group).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	result, err := reconciler.ReconcileDelete(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter <= 0 {
		t.Fatalf("expected requeue when referenced by user group, got %s", result.RequeueAfter)
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err != nil {
		t.Fatalf("failed to get updated user: %v", err)
	}
	if !containsFinalizer(updatedUser.Finalizers, UserGroupUserFinalizer) {
		t.Fatalf("expected user-group finalizer to remain, got %v", updatedUser.Finalizers)
	}
}

// TestReconcileDelete_PreservesAdoptedAPIKeySecret verifies that deleting a
// PocketIDUser removes the API key secrets the operator created but never
// touches a user-provided secret adopted via secretRef.
func TestReconcileDelete_PreservesAdoptedAPIKeySecret(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "secret-cleanup-user",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
		},
		Status: pocketidinternalv1alpha1.PocketIDUserStatus{
			APIKeys: []pocketidinternalv1alpha1.APIKeyStatus{
				{Name: "generated", SecretName: "generated-key-secret"},
				{Name: "adopted", SecretName: "user-owned-secret"},
			},
		},
	}

	// Operator-created API key secret (carries the managed-by label).
	managed := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "generated-key-secret",
			Namespace: "default",
			Labels:    map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
		},
	}
	// User-provided secret adopted via secretRef (no managed-by label).
	adopted := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "user-owned-secret",
			Namespace: "default",
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, managed, adopted).
		WithStatusSubresource(user).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}
	if _, err := reconciler.ReconcileDelete(context.Background(), user); err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	if err := client.Get(context.Background(), types.NamespacedName{Name: "generated-key-secret", Namespace: "default"}, &corev1.Secret{}); !errors.IsNotFound(err) {
		t.Fatalf("expected operator-managed API key secret to be deleted, got err=%v", err)
	}
	if err := client.Get(context.Background(), types.NamespacedName{Name: "user-owned-secret", Namespace: "default"}, &corev1.Secret{}); err != nil {
		t.Fatalf("expected adopted user-owned secret to be preserved, got err=%v", err)
	}
}

func containsFinalizer(finalizers []string, target string) bool {
	return slices.Contains(finalizers, target)
}

func TestReconcileDelete_SkipsPocketIDDeletionByDefault(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "delete-skip-user",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
		},
		Status: pocketidinternalv1alpha1.PocketIDUserStatus{
			UserID: "test-user-id",
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user).
		WithStatusSubresource(user).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}

	// ReconcileDelete should succeed without calling Pocket-ID API
	// (no instance exists, but it should skip deletion anyway due to missing annotation)
	result, err := reconciler.ReconcileDelete(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter > 0 {
		t.Fatalf("expected no requeue, got %s", result.RequeueAfter)
	}

	// User should be deleted (finalizer removed)
	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err == nil {
		if containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
			t.Fatalf("expected finalizer to be removed, got %v", updatedUser.Finalizers)
		}
	} else if !errors.IsNotFound(err) {
		t.Fatalf("failed to get updated user: %v", err)
	}
}

func TestReconcileDelete_SkipsPocketIDDeletionWithWrongAnnotationValue(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "delete-skip-wrong-annotation",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
			Annotations: map[string]string{
				DeleteFromPocketIDAnnotation: "false",
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserStatus{
			UserID: "test-user-id",
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user).
		WithStatusSubresource(user).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}

	// ReconcileDelete should succeed without calling Pocket-ID API
	result, err := reconciler.ReconcileDelete(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter > 0 {
		t.Fatalf("expected no requeue, got %s", result.RequeueAfter)
	}

	// User should be deleted (finalizer removed)
	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err == nil {
		if containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
			t.Fatalf("expected finalizer to be removed, got %v", updatedUser.Finalizers)
		}
	} else if !errors.IsNotFound(err) {
		t.Fatalf("failed to get updated user: %v", err)
	}
}

func TestReconcileDelete_AttemptsPocketIDDeletionWithAnnotation(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "delete-with-annotation",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
			Annotations: map[string]string{
				DeleteFromPocketIDAnnotation: "true",
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserStatus{
			UserID: "test-user-id",
		},
	}

	client := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user).
		WithStatusSubresource(user).
		Build()

	reconciler := &Reconciler{Client: client, APIReader: client, Scheme: scheme}

	// ReconcileDelete should proceed with deletion attempt
	// Since no instance exists, it will log and continue with finalizer removal
	result, err := reconciler.ReconcileDelete(context.Background(), user)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if result.RequeueAfter > 0 {
		t.Fatalf("expected no requeue, got %s", result.RequeueAfter)
	}

	// User should be deleted (finalizer removed)
	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	if err := client.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser); err == nil {
		if containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
			t.Fatalf("expected finalizer to be removed, got %v", updatedUser.Finalizers)
		}
	} else if !errors.IsNotFound(err) {
		t.Fatalf("failed to get updated user: %v", err)
	}
}

// deletedInPocketIDServer answers the way pocket-id does for something already gone.
func deletedInPocketIDServer(t *testing.T, calls *int) *httptest.Server {
	t.Helper()
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-ID", "req-gone")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"User not found","code":"user_not_found","request_id":"req-gone"}`))
	}))
	ts.Start()
	return ts
}

// Deleting the user in Pocket-ID first and the resource second must not wedge the
// finalizer.
func TestReconcileDelete_UserAlreadyDeletedInPocketID(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	calls := 0
	ts := deletedInPocketIDServer(t, &calls)

	now := metav1.NewTime(time.Now())
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "auth-user",
			Namespace:         "default",
			Finalizers:        []string{UserFinalizer},
			DeletionTimestamp: &now,
			Annotations:       map[string]string{DeleteFromPocketIDAnnotation: "true"},
		},
	}
	user.Status.UserID = "already-gone"

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "instance", Namespace: "default"},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			External: &pocketidinternalv1alpha1.ExternalInstanceConfig{
				URL: ts.URL,
				APIKeySecretRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "admin-token"},
					Key:                  "token",
				},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDInstanceStatus{Version: common.MinimumSupportedPocketIDVersion},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "admin-token", Namespace: "default"},
		Data:       map[string][]byte{"token": []byte("key")},
	}

	k8s := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(user, instance, secret).
		Build()

	reconciler := &Reconciler{Client: k8s, APIReader: k8s, Scheme: scheme}
	if _, err := reconciler.ReconcileDelete(context.Background(), user); err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}
	if calls == 0 {
		t.Fatal("the delete never reached Pocket-ID, so this proves nothing about a 404")
	}

	updatedUser := &pocketidinternalv1alpha1.PocketIDUser{}
	err := k8s.Get(context.Background(), types.NamespacedName{Name: user.Name, Namespace: user.Namespace}, updatedUser)
	switch {
	case err == nil:
		if containsFinalizer(updatedUser.Finalizers, UserFinalizer) {
			t.Fatalf("finalizer still present after the user was already gone: %v", updatedUser.Finalizers)
		}
	case !errors.IsNotFound(err):
		t.Fatalf("failed to get updated user: %v", err)
	}
}
