package helpers

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

func secretsTestClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func managedSecret(name string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
			Labels:    map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
		},
	}
}

func unmanagedSecret(name string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: "default",
		},
	}
}

func secretExists(t *testing.T, c client.Client, name string) bool {
	t.Helper()
	err := c.Get(context.Background(), types.NamespacedName{Name: name, Namespace: "default"}, &corev1.Secret{})
	if err == nil {
		return true
	}
	if apierrors.IsNotFound(err) {
		return false
	}
	t.Fatalf("unexpected error getting secret %s: %v", name, err)
	return false
}

func TestDeleteSecretIfManaged(t *testing.T) {
	owner := unmanagedSecret("parent")
	owner.UID = "expected"
	for _, tc := range []struct {
		name                    string
		controller              types.UID
		managed, stale, deleted bool
	}{
		{"owned", owner.UID, true, false, true}, {"foreign", "other", true, false, false}, {"unowned", "", true, false, false},
		{"unmanaged", owner.UID, false, false, false}, {"changed since read", owner.UID, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := unmanagedSecret("output")
			if tc.managed {
				secret = managedSecret("output")
			}
			if tc.controller != "" {
				secret.OwnerReferences = []metav1.OwnerReference{{UID: tc.controller, Controller: new(true)}}
			}
			c := secretsTestClient(t, secret)
			if tc.stale {
				// The read returns an older version, as a lagging cache would.
				c = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						err := c.Get(ctx, key, obj, opts...)
						obj.SetResourceVersion("1")
						return err
					},
				})
			}
			if err := DeleteSecretIfManaged(t.Context(), c, owner, secret.Name); (err != nil) != tc.stale {
				t.Fatalf("error = %v, want error %v", err, tc.stale)
			}
			if secretExists(t, c, secret.Name) == tc.deleted {
				t.Errorf("expected deleted=%v", tc.deleted)
			}
			if err := DeleteSecretIfManaged(t.Context(), c, owner, "missing"); err != nil {
				t.Fatal(err)
			}
		})
	}
}
