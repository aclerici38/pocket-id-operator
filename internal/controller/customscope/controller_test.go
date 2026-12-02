package customscope

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
)

// Scope keys are per instance, so only a policy for the scope's own instance protects it.
func TestIsScopeReferencedByPolicy_OnlyCountsTheScopesInstance(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	selector := func(name string) *metav1.LabelSelector {
		return &metav1.LabelSelector{MatchLabels: map[string]string{"instance": name}}
	}
	instance := func(name string) *pocketidinternalv1alpha1.PocketIDInstance {
		return &pocketidinternalv1alpha1.PocketIDInstance{ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "default", UID: types.UID(name), Labels: map[string]string{"instance": name},
		}}
	}
	policy := func(instanceName string) *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy {
		return &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "policy-" + instanceName, Namespace: "default"},
			Spec: pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{
				InstanceSelector: selector(instanceName),
				ClaimMappings:    []pocketidinternalv1alpha1.ClaimMapping{{ClaimName: "c", Scopes: []string{"read:orders"}}},
			},
		}
	}
	scope := &pocketidinternalv1alpha1.PocketIDCustomScope{
		ObjectMeta: metav1.ObjectMeta{Name: "scope", Namespace: "default"},
		Spec:       pocketidinternalv1alpha1.PocketIDCustomScopeSpec{InstanceSelector: selector("a"), Key: "read:orders"},
	}

	for _, tc := range []struct {
		policyInstance string
		want           bool
	}{{"b", false}, {"a", true}} {
		c := fake.NewClientBuilder().
			WithScheme(scheme).
			WithObjects(instance("a"), instance("b"), policy(tc.policyInstance)).
			WithIndex(&pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}, common.ClaimMappingPolicyScopeIndexKey, func(o client.Object) []string {
				return helpers.ClaimMappingPolicyScopes(o.(*pocketidinternalv1alpha1.PocketIDClaimMappingPolicy))
			}).
			Build()

		got, err := (&Reconciler{BaseReconciler: common.BaseReconciler{Client: c}}).isScopeReferencedByPolicy(context.Background(), scope)
		if err != nil || got != tc.want {
			t.Errorf("policy on instance %q: got (%v, %v), want %v", tc.policyInstance, got, err, tc.want)
		}
	}
}
