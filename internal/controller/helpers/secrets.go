package helpers

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// DeleteSecretIfManaged deletes a secret by name only if it exists and is
// managed by the operator
func DeleteSecretIfManaged(ctx context.Context, c client.Client, owner client.Object, name string) error {
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: owner.GetNamespace(), Name: name}, secret); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !common.IsManagedByOperator(secret) || !metav1.IsControlledBy(secret, owner) {
		return nil
	}
	// The preconditions keep the delete to the Secret whose ownership was just checked.
	if err := c.Delete(ctx, secret, client.Preconditions{UID: &secret.UID, ResourceVersion: &secret.ResourceVersion}); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("delete secret %s: %w", name, err)
	}
	return nil
}
