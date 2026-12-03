package instance

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// The static API key Secret is always the operator's: one the instance doesn't control is an
// error, and on its own it restores a missing token and the managed-by label.
func TestEnsureStaticAPIKeySecret_ExistingSecret(t *testing.T) {
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "inst", Namespace: "default", UID: "inst-uid"},
	}
	ownedBy := func(kind, name string, uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{
			APIVersion: pocketidinternalv1alpha1.GroupVersion.String(), Kind: kind, Name: name, UID: uid, Controller: ptr.To(true),
		}}
	}
	instanceOwned := ownedBy("PocketIDInstance", instance.Name, instance.UID)

	for name, tc := range map[string]struct {
		owners  []metav1.OwnerReference
		token   string
		wantErr bool
	}{
		"user-provided":               {token: "user-token", wantErr: true},
		"controlled by another owner": {token: "user-token", owners: ownedBy("Other", "owner", "other-uid"), wantErr: true},
		"controlled by the instance":  {token: "kept-token", owners: instanceOwned},
		"controlled without a token":  {owners: instanceOwned},
	} {
		t.Run(name, func(t *testing.T) {
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: common.StaticAPIKeySecretName(instance.Name), Namespace: instance.Namespace, OwnerReferences: tc.owners,
				},
				Data: map[string][]byte{"token": []byte(tc.token)},
			}
			r := volumeTestReconciler(t, secret)

			token, err := r.ensureStaticAPIKeySecret(context.Background(), instance)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error for a Secret the instance doesn't control, got token %q", token)
				}
				return
			}
			if err != nil {
				t.Fatalf("ensureStaticAPIKeySecret: %v", err)
			}
			if token == "" || tc.token != "" && token != tc.token {
				t.Errorf("token: got %q, want %q or a generated one", token, tc.token)
			}
			got := &corev1.Secret{}
			if err := r.Get(context.Background(), client.ObjectKeyFromObject(secret), got); err != nil {
				t.Fatalf("get secret: %v", err)
			}
			if !common.IsManagedByOperator(got) || string(got.Data["token"]) != token {
				t.Errorf("Secret not restored: labels %v, token %q, want managed-by and %q", got.Labels, got.Data["token"], token)
			}
		})
	}
}
