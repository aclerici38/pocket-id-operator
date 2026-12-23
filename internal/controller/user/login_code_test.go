package user

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
)

func loginCodeUser(code *pocketidinternalv1alpha1.LoginCodeStatus) *pocketidinternalv1alpha1.PocketIDUser {
	return &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: "default", UID: "alice-uid"},
		Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{LoginCodeOnCreate: true},
		Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "alice-id", LoginCode: code},
	}
}

func loginCode(expiresIn time.Duration) *pocketidinternalv1alpha1.LoginCodeStatus {
	return &pocketidinternalv1alpha1.LoginCodeStatus{SecretName: "alice-login-code", ExpiresAt: new(metav1.NewTime(time.Now().Add(expiresIn)))}
}

// getLoginCode returns the stored user, and its login code Secret or nil.
func getLoginCode(t *testing.T, c client.Client) (*pocketidinternalv1alpha1.PocketIDUser, *corev1.Secret) {
	t.Helper()
	user, secret := &pocketidinternalv1alpha1.PocketIDUser{}, &corev1.Secret{}
	if err := c.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: "alice"}, user); err != nil {
		t.Fatalf("get user: %v", err)
	}
	err := c.Get(t.Context(), client.ObjectKey{Namespace: "default", Name: "alice-login-code"}, secret)
	if client.IgnoreNotFound(err) != nil {
		t.Fatalf("get secret: %v", err)
	}
	if err != nil {
		return user, nil
	}
	return user, secret
}

func TestReconcile_GeneratesLoginCode(t *testing.T) {
	pending := loginCodeUser(&pocketidinternalv1alpha1.LoginCodeStatus{})
	annotated := loginCodeUser(nil)
	annotated.Annotations = map[string]string{GenerateLoginCodeAnnotation: "true"}

	for name, user := range map[string]*pocketidinternalv1alpha1.PocketIDUser{"pending": pending, "annotated": annotated} {
		t.Run(name, func(t *testing.T) {
			f := &fakeUsers{users: []map[string]any{pocketIDUser("alice-id", "alice", "")}}
			objs := append(externalInstance(t, f.handler()), user)
			// Recording the first code fails, which must not lose the request.
			failed := false
			fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(objs...).WithStatusSubresource(objs[0], user).
				WithInterceptorFuncs(interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					if code := obj.(*pocketidinternalv1alpha1.PocketIDUser).Status.LoginCode; !failed && code != nil && code.ExpiresAt != nil {
						failed = true
						return errors.New("boom")
					}
					return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
				}}).Build()
			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
			reconcile := func() ctrl.Result {
				t.Helper()
				result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(user)})
				if err != nil {
					t.Fatalf("Reconcile: %v", err)
				}
				return result
			}
			reconcile()
			reconcile()

			latest, secret := getLoginCode(t, fc)
			wantURL := objs[0].(*pocketidinternalv1alpha1.PocketIDInstance).Spec.External.URL + "/lc/one-time-token"
			if secret == nil || !metav1.IsControlledBy(secret, user) || string(secret.Data["code"]) != "one-time-token" || string(secret.Data["url"]) != wantURL {
				t.Errorf("secret = %+v", secret)
			}
			code := latest.Status.LoginCode
			if code == nil || code.SecretName != "alice-login-code" || code.ExpiresAt == nil {
				t.Fatalf("status.loginCode = %+v", code)
			}
			// The TTL is in seconds.
			if left := time.Until(code.ExpiresAt.Time); f.tokenTTL != loginTokenTTL.Seconds() || left > loginTokenTTL || left < loginTokenTTL-time.Minute {
				t.Errorf("ttl = %v, code expires in %v", f.tokenTTL, left)
			}
			if helpers.HasAnnotation(latest, GenerateLoginCodeAnnotation, "true") {
				t.Error("annotation not removed")
			}

			// A live code is left alone, and the next reconcile is due when it expires.
			f.tokenTTL = nil
			latest.Status.LoginCode = loginCode(time.Minute)
			if err := fc.Status().Update(t.Context(), latest); err != nil {
				t.Fatalf("update status: %v", err)
			}
			if result := reconcile(); f.tokenTTL != nil || result.RequeueAfter > time.Minute {
				t.Errorf("ttl = %v, RequeueAfter = %v; want no new code and a requeue at expiry", f.tokenTTL, result.RequeueAfter)
			}
		})
	}
}

func TestGenerateLoginCode_NoURLWithoutAppURL(t *testing.T) {
	user := loginCodeUser(&pocketidinternalv1alpha1.LoginCodeStatus{})
	fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(user).WithStatusSubresource(user).Build()
	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
	if err := r.generateLoginCode(t.Context(), user, (&fakeUsers{}).client(t), &pocketidinternalv1alpha1.PocketIDInstance{}); err != nil {
		t.Fatalf("generateLoginCode: %v", err)
	}
	if _, secret := getLoginCode(t, fc); secret == nil || len(secret.Data) != 1 || string(secret.Data["code"]) != "one-time-token" {
		t.Errorf("secret = %+v, want only the code", secret)
	}
}

func TestGenerateLoginCode_LeavesForeignSecretAlone(t *testing.T) {
	user := loginCodeUser(&pocketidinternalv1alpha1.LoginCodeStatus{})
	foreign := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-login-code", Namespace: "default"}, Data: map[string][]byte{"mine": []byte("x")}}
	fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(user, foreign).WithStatusSubresource(user).Build()
	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
	f := &fakeUsers{}
	if err := r.generateLoginCode(t.Context(), user, f.client(t), &pocketidinternalv1alpha1.PocketIDInstance{}); err == nil || f.tokenTTL != nil {
		t.Errorf("err = %v, ttl = %v; want an error before a code is created", err, f.tokenTTL)
	}
	if _, secret := getLoginCode(t, fc); secret == nil || len(secret.Data) != 1 || len(secret.Labels) != 0 || len(secret.OwnerReferences) != 0 {
		t.Errorf("secret = %+v, want it unchanged", secret)
	}
}

// There is no instance, so this also proves the cleanup doesn't depend on Pocket-ID.
func TestReconcile_CleansUpLoginCode(t *testing.T) {
	tests := map[string]struct {
		code                   *pocketidinternalv1alpha1.LoginCodeStatus
		secret                 bool
		wantStatus, wantSecret bool
	}{
		"expired":                 {code: loginCode(-time.Second), secret: true},
		"live":                    {code: loginCode(time.Minute), secret: true, wantStatus: true, wantSecret: true},
		"live but Secret deleted": {code: loginCode(time.Minute)},
		"pending":                 {code: &pocketidinternalv1alpha1.LoginCodeStatus{}, wantStatus: true},
		"Secret without a status": {secret: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			user := loginCodeUser(tt.code)
			fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(user).WithStatusSubresource(user).Build()
			if tt.secret {
				if err := applyUserSecret(t.Context(), fc, fc.Scheme(), user, "alice-login-code", nil, nil); err != nil {
					t.Fatalf("create secret: %v", err)
				}
			}
			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(user)}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			latest, secret := getLoginCode(t, fc)
			if (latest.Status.LoginCode != nil) != tt.wantStatus || (secret != nil) != tt.wantSecret {
				t.Errorf("status = %+v, secret = %v", latest.Status.LoginCode, secret)
			}
		})
	}
}
