package common

import (
	"cmp"
	"context"
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

// Field indexes from a referenced object's "namespace/name", or a scope key, to the objects that reference it.
const (
	OIDCClientAllowedGroupIndexKey       = "pocketidoidcclient.allowedGroup"
	OIDCClientAPIAccessIndexKey          = "pocketidoidcclient.apiAccess"
	OIDCClientClaimMappingPolicyIndexKey = "pocketidoidcclient.claimMappingPolicy"
	UserGroupUserRefIndexKey             = "pocketidusergroup.userRef"
	UserGroupAllowedOIDCClientIndexKey   = "pocketidusergroup.allowedOIDCClient"
	ClaimMappingPolicyScopeIndexKey      = "pocketidclaimmappingpolicy.scope"
	APIClientRefIndexKey                 = "pocketidapi.tokenExchange.clientRef"
)

// Index is a field index the controllers look references up by.
type Index struct {
	Object  client.Object
	Field   string
	Extract client.IndexerFunc
}

// Indexes are every field index the controllers use. They are registered once for the manager,
// since a controller looks references up in indexes on kinds other controllers reconcile.
var Indexes = []Index{
	{&pocketidv1alpha1.PocketIDOIDCClient{}, OIDCClientAllowedGroupIndexKey, func(o client.Object) []string {
		c := o.(*pocketidv1alpha1.PocketIDOIDCClient)
		var keys []string
		for _, ref := range c.Spec.AllowedUserGroups {
			keys = appendRefKey(keys, ref.Namespace, ref.Name, c.Namespace)
		}
		return keys
	}},
	{&pocketidv1alpha1.PocketIDOIDCClient{}, OIDCClientAPIAccessIndexKey, func(o client.Object) []string {
		c := o.(*pocketidv1alpha1.PocketIDOIDCClient)
		var keys []string
		for _, grant := range c.Spec.APIAccess {
			keys = appendRefKey(keys, grant.APIRef.Namespace, grant.APIRef.Name, c.Namespace)
		}
		return keys
	}},
	{&pocketidv1alpha1.PocketIDOIDCClient{}, OIDCClientClaimMappingPolicyIndexKey, func(o client.Object) []string {
		if key, ok := ClaimMappingPolicyRef(o.(*pocketidv1alpha1.PocketIDOIDCClient)); ok {
			return []string{key.String()}
		}
		return nil
	}},
	{&pocketidv1alpha1.PocketIDUserGroup{}, UserGroupUserRefIndexKey, func(o client.Object) []string {
		g := o.(*pocketidv1alpha1.PocketIDUserGroup)
		if g.Spec.Users == nil {
			return nil
		}
		var keys []string
		for _, ref := range g.Spec.Users.UserRefs {
			keys = appendRefKey(keys, ref.Namespace, ref.Name, g.Namespace)
		}
		return keys
	}},
	{&pocketidv1alpha1.PocketIDUserGroup{}, UserGroupAllowedOIDCClientIndexKey, func(o client.Object) []string {
		g := o.(*pocketidv1alpha1.PocketIDUserGroup)
		var keys []string
		for _, ref := range g.Spec.AllowedOIDCClients {
			keys = appendRefKey(keys, ref.Namespace, ref.Name, g.Namespace)
		}
		return keys
	}},
	{&pocketidv1alpha1.PocketIDClaimMappingPolicy{}, ClaimMappingPolicyScopeIndexKey, func(o client.Object) []string {
		return ClaimMappingPolicyScopes(o.(*pocketidv1alpha1.PocketIDClaimMappingPolicy))
	}},
	{&pocketidv1alpha1.PocketIDAPI{}, APIClientRefIndexKey, func(o client.Object) []string {
		api := o.(*pocketidv1alpha1.PocketIDAPI)
		if api.Spec.TokenExchange == nil || api.Spec.TokenExchange.ClientRef == nil {
			return nil
		}
		ref := api.Spec.TokenExchange.ClientRef
		return appendRefKey(nil, ref.Namespace, ref.Name, api.Namespace)
	}},
}

// AddIndexes registers Indexes with the manager's field indexer.
func AddIndexes(ctx context.Context, indexer client.FieldIndexer) error {
	for _, index := range Indexes {
		if err := indexer.IndexField(ctx, index.Object, index.Field, index.Extract); err != nil {
			return err
		}
	}
	return nil
}

// RefKey returns the object a reference names. Its namespace defaults to the referrer's.
func RefKey(namespace, name, referrerNamespace string) client.ObjectKey {
	return client.ObjectKey{Namespace: cmp.Or(namespace, referrerNamespace), Name: name}
}

// appendRefKey appends the index key of a reference, skipping one without a name.
func appendRefKey(keys []string, namespace, name, referrerNamespace string) []string {
	if name == "" {
		return keys
	}
	return append(keys, RefKey(namespace, name, referrerNamespace).String())
}

// ClaimMappingPolicyRef returns the PocketIDClaimMappingPolicy CR the OIDC client references, if any.
func ClaimMappingPolicyRef(oidcClient *pocketidv1alpha1.PocketIDOIDCClient) (client.ObjectKey, bool) {
	ref := oidcClient.Spec.ClaimMappingPolicyRef
	if ref == nil || ref.Name == "" {
		return client.ObjectKey{}, false
	}
	return RefKey(ref.Namespace, ref.Name, oidcClient.Namespace), true
}

// ClaimMappingPolicyScopes returns every scope key the policy releases claims with.
func ClaimMappingPolicyScopes(policy *pocketidv1alpha1.PocketIDClaimMappingPolicy) []string {
	var keys []string
	for _, mapping := range policy.Spec.ClaimMappings {
		keys = append(keys, mapping.Scopes...)
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// IsReferenced reports whether an object of list's kind holds key in its field index. Objects
// being deleted don't count, so objects referencing each other can't block each other's deletion.
func IsReferenced(ctx context.Context, c client.Reader, list client.ObjectList, field, key string) (bool, error) {
	if err := c.List(ctx, list, client.MatchingFields{field: key}); err != nil {
		return false, err
	}
	items, err := meta.ExtractList(list)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(items, func(item runtime.Object) bool {
		return item.(client.Object).GetDeletionTimestamp().IsZero()
	}), nil
}

// ReferrerRequests returns a request for each object of list's kind that holds key in its field index.
func ReferrerRequests(ctx context.Context, c client.Reader, list client.ObjectList, field, key string) []reconcile.Request {
	if err := c.List(ctx, list, client.MatchingFields{field: key}); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list referrers", "index", field, "key", key)
		return nil
	}
	items, _ := meta.ExtractList(list)
	requests := make([]reconcile.Request, 0, len(items))
	for _, item := range items {
		requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(item.(client.Object))})
	}
	return requests
}

// EnqueueReferrers enqueues the objects of list's kind that hold the changed object's key in their field index.
func EnqueueReferrers(c client.Reader, list client.ObjectList, field string) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		return ReferrerRequests(ctx, c, list.DeepCopyObject().(client.ObjectList), field, client.ObjectKeyFromObject(obj).String())
	})
}
