// Package commontest builds fakes for testing the controllers.
package commontest

import (
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// NewClientBuilder returns a fake client builder for scheme, which must hold the pocketid.internal
// types, with every field index the controllers use, so reference lookups behave as they do
// against the manager's cache.
func NewClientBuilder(scheme *runtime.Scheme) *fake.ClientBuilder {
	b := fake.NewClientBuilder().WithScheme(scheme)
	for _, index := range common.Indexes {
		b = b.WithIndex(index.Object, index.Field, index.Extract)
	}
	return b
}
