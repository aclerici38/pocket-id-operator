package common

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

func TestIndexes(t *testing.T) {
	meta := metav1.ObjectMeta{Name: "referrer", Namespace: "apps"}
	for _, tc := range []struct {
		field string
		obj   client.Object
		want  []string
	}{
		{OIDCClientAllowedGroupIndexKey, &pocketidv1alpha1.PocketIDOIDCClient{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidv1alpha1.NamespacedUserGroupReference{
				{GroupName: "developers"}, {GroupID: "gid-dev"}, {Name: "admins"}, {Name: "admins", Namespace: "other"},
			},
		}}, []string{"apps/admins", "other/admins"}},
		{OIDCClientAPIAccessIndexKey, &pocketidv1alpha1.PocketIDOIDCClient{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDOIDCClientSpec{
			APIAccess: []pocketidv1alpha1.OIDCClientAPIAccess{
				{BuiltIn: true}, {APIRef: pocketidv1alpha1.NamespacedAPIReference{Name: "orders"}},
				{APIRef: pocketidv1alpha1.NamespacedAPIReference{Name: "billing", Namespace: "finance"}},
			},
		}}, []string{"apps/orders", "finance/billing"}},
		{OIDCClientClaimMappingPolicyIndexKey, &pocketidv1alpha1.PocketIDOIDCClient{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDOIDCClientSpec{
			ClaimMappingPolicyRef: &pocketidv1alpha1.NamespacedClaimMappingPolicyReference{Name: "groups"},
		}}, []string{"apps/groups"}},
		{OIDCClientClaimMappingPolicyIndexKey, &pocketidv1alpha1.PocketIDOIDCClient{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDOIDCClientSpec{
			ClaimMappingPolicyRef: &pocketidv1alpha1.NamespacedClaimMappingPolicyReference{PolicyName: "groups"},
		}}, nil},
		{UserGroupUserRefIndexKey, &pocketidv1alpha1.PocketIDUserGroup{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDUserGroupSpec{
			Users: &pocketidv1alpha1.UserGroupUsers{UserRefs: []pocketidv1alpha1.NamespacedUserReference{{Name: "alice"}, {Name: ""}, {Name: "bob", Namespace: "staff"}}},
		}}, []string{"apps/alice", "staff/bob"}},
		{UserGroupUserRefIndexKey, &pocketidv1alpha1.PocketIDUserGroup{ObjectMeta: meta}, nil},
		{UserGroupAllowedOIDCClientIndexKey, &pocketidv1alpha1.PocketIDUserGroup{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidv1alpha1.NamespacedOIDCClientReference{{Name: ""}, {Name: "grafana"}},
		}}, []string{"apps/grafana"}},
		{ClaimMappingPolicyScopeIndexKey, &pocketidv1alpha1.PocketIDClaimMappingPolicy{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDClaimMappingPolicySpec{
			ClaimMappings: []pocketidv1alpha1.ClaimMapping{{Scopes: []string{"groups", "profile"}}, {Scopes: []string{"groups"}}},
		}}, []string{"groups", "profile"}},
		{APIClientRefIndexKey, &pocketidv1alpha1.PocketIDAPI{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDAPISpec{
			TokenExchange: &pocketidv1alpha1.APITokenExchange{ClientRef: &pocketidv1alpha1.NamespacedOIDCClientReference{Name: "orders"}},
		}}, []string{"apps/orders"}},
		{APIClientRefIndexKey, &pocketidv1alpha1.PocketIDAPI{ObjectMeta: meta, Spec: pocketidv1alpha1.PocketIDAPISpec{
			TokenExchange: &pocketidv1alpha1.APITokenExchange{ClientID: "id"},
		}}, nil},
		{APIClientRefIndexKey, &pocketidv1alpha1.PocketIDAPI{ObjectMeta: meta}, nil},
	} {
		t.Run(tc.field, func(t *testing.T) {
			i := slices.IndexFunc(Indexes, func(index Index) bool { return index.Field == tc.field })
			if got := Indexes[i].Extract(tc.obj); !slices.Equal(got, tc.want) {
				t.Errorf("%s = %v, want %v", tc.field, got, tc.want)
			}
		})
	}
}
