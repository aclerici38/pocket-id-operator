package user

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

func TestReconcile_SecretsCreateDisabled(t *testing.T) {
	plain := loginCodeUser(nil)
	plain.Status.UserInfoSecretName = "alice-user-data"
	expired := loginCodeUser(loginCode(-time.Minute))
	withdrawn := loginCodeUser(&pocketidinternalv1alpha1.LoginCodeStatus{})
	withdrawn.Spec.LoginCodeOnCreate = false
	apiKeys := loginCodeUser(nil)
	apiKeys.Spec.APIKeys = []pocketidinternalv1alpha1.APIKeySpec{{Name: "ci"}}
	code := loginCodeUser(nil)
	code.Annotations = map[string]string{GenerateLoginCodeAnnotation: "true"}

	for name, tc := range map[string]struct {
		user       *pocketidinternalv1alpha1.PocketIDUser
		wantReason string
	}{
		"plain":          {plain, "Reconciled"},
		"expired code":   {expired, "Reconciled"},
		"withdrawn code": {withdrawn, "Reconciled"},
		"API keys":       {apiKeys, "APIKeyError"},
		"login code":     {code, "LoginCodeError"},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeUsers{users: []map[string]any{pocketIDUser("alice-id", "alice", "")}}
			objs := append(externalInstance(t, f.handler()), tc.user)
			fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(objs...).WithStatusSubresource(objs[0], tc.user).Build()
			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc, Disabled: common.DisabledFeatures{SecretsCreate: true}}}

			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tc.user)}); err != nil {
				t.Fatal(err)
			}
			got, _ := getLoginCode(t, fc)
			if ready := meta.FindStatusCondition(got.Status.Conditions, "Ready"); ready == nil || ready.Reason != tc.wantReason {
				t.Errorf("Ready = %+v, want reason %s", ready, tc.wantReason)
			}
			if got.Status.UserInfoSecretName != "" || got.Status.LoginCode != nil {
				t.Errorf("status = %+v, want no Secrets", got.Status)
			}
			// Nothing may be issued that can't be stored.
			for _, call := range f.calls {
				if !strings.HasPrefix(call, "patch ") && !strings.HasPrefix(call, "claims ") {
					t.Errorf("unexpected Pocket-ID call %q", call)
				}
			}
			secrets := &corev1.SecretList{}
			if err := fc.List(t.Context(), secrets); err != nil || len(secrets.Items) != 1 {
				t.Errorf("got %d Secrets, %v; want only the admin token", len(secrets.Items), err)
			}
		})
	}
}

func TestReconcile_LeavesForeignUserDataSecretAlone(t *testing.T) {
	user := loginCodeUser(nil)
	foreign := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-user-data", Namespace: "default"}, Data: map[string][]byte{"mine": []byte("x")}}
	f := &fakeUsers{users: []map[string]any{pocketIDUser("alice-id", "alice", "")}}
	objs := append(externalInstance(t, f.handler()), user, foreign)
	fc := fake.NewClientBuilder().WithScheme(userTestScheme()).WithObjects(objs...).WithStatusSubresource(objs[0], user).Build()
	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}

	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(user)}); err != nil {
		t.Fatal(err)
	}
	got, _ := getLoginCode(t, fc)
	if ready := meta.FindStatusCondition(got.Status.Conditions, "Ready"); ready == nil || ready.Reason != "SecretConflict" {
		t.Errorf("Ready = %+v, want reason SecretConflict", ready)
	}
	secret := &corev1.Secret{}
	if err := fc.Get(t.Context(), client.ObjectKeyFromObject(foreign), secret); err != nil || len(secret.Data) != 1 || len(secret.Labels) != 0 || len(secret.OwnerReferences) != 0 {
		t.Errorf("secret = %+v, %v; want it unchanged", secret, err)
	}
}
