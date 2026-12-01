package common

import (
	"context"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Apply server-side applies obj, taking back fields another manager changed (kubectl scale, kubectl edit).
func Apply(ctx context.Context, c client.Client, obj runtime.ApplyConfiguration) error {
	return c.Apply(ctx, obj, client.FieldOwner("pocket-id-operator"), client.ForceOwnership)
}
