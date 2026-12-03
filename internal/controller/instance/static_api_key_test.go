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

// Only a Secret the instance controls gets its managed-by label back; a user's is never adopted,
// even when the operator fills in its missing token.
func TestEnsureStaticAPIKeySecret_UnlabelledSecret(t *testing.T) {
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "inst", Namespace: "default", UID: "inst-uid"},
	}
	ownedBy := func(kind, name string, uid types.UID) []metav1.OwnerReference {
		return []metav1.OwnerReference{{
			APIVersion: pocketidinternalv1alpha1.GroupVersion.String(), Kind: kind, Name: name, UID: uid, Controller: ptr.To(true),
		}}
	}

	for name, tc := range map[string]struct {
		owners      []metav1.OwnerReference
		token       string
		wantLabeled bool
	}{
		"user-provided":                 {token: "user-token"},
		"user-provided without a token": {},
		"controlled by another owner":   {token: "user-token", owners: ownedBy("Other", "owner", "other-uid")},
		"controlled by the instance":    {token: "user-token", owners: ownedBy("PocketIDInstance", instance.Name, instance.UID), wantLabeled: true},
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
			if common.IsManagedByOperator(got) != tc.wantLabeled {
				t.Errorf("managed-by label: got %v, want %v", common.IsManagedByOperator(got), tc.wantLabeled)
			}
			if len(got.OwnerReferences) != len(tc.owners) {
				t.Errorf("owner references changed: got %v, want %v", got.OwnerReferences, tc.owners)
			}
		})
	}
}
