package helpers

import (
	"context"
	stderrors "errors"
	"fmt"
	"net/http"
	"slices"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

// ErrUserGroupNotFound marks a reference to a Pocket-ID user group that does not
// exist. It is a spec error rather than a transient failure, so callers can surface
// it distinctly instead of as a generic reconcile error.
var ErrUserGroupNotFound = stderrors.New("user group not found in Pocket-ID")

// IsResourceReady checks if a resource has the Ready condition set to True
func IsResourceReady(conditions []metav1.Condition) bool {
	readyCondition := meta.FindStatusCondition(conditions, "Ready")
	return readyCondition != nil && readyCondition.Status == metav1.ConditionTrue
}

// ResolveUserReferences resolves PocketIDUser references to user IDs
func ResolveUserReferences(
	ctx context.Context,
	c client.Client,
	refs []pocketidv1alpha1.NamespacedUserReference,
	defaultNamespace string,
) ([]string, error) {
	userIDs := make([]string, 0, len(refs))

	for _, ref := range refs {
		if ref.Name == "" {
			return nil, fmt.Errorf("user reference contains an empty name")
		}

		namespace := ref.Namespace
		if namespace == "" {
			namespace = defaultNamespace
		}

		user := &pocketidv1alpha1.PocketIDUser{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, user); err != nil {
			return nil, fmt.Errorf("get user %s: %w", ref.Name, err)
		}

		if !IsResourceReady(user.Status.Conditions) {
			return nil, fmt.Errorf("user %s is not ready (Ready condition not True)", ref.Name)
		}

		if user.Status.UserID == "" {
			return nil, fmt.Errorf("user %s has no UserID in status", ref.Name)
		}

		userIDs = append(userIDs, user.Status.UserID)
	}

	return userIDs, nil
}

// ResolveOIDCClientReferences resolves PocketIDOIDCClient references to client IDs
func ResolveOIDCClientReferences(
	ctx context.Context,
	c client.Client,
	refs []pocketidv1alpha1.NamespacedOIDCClientReference,
	defaultNamespace string,
) ([]string, error) {
	clientIDs := make([]string, 0, len(refs))

	for _, ref := range refs {
		if ref.Name == "" {
			return nil, fmt.Errorf("OIDC client reference contains an empty name")
		}

		namespace := ref.Namespace
		if namespace == "" {
			namespace = defaultNamespace
		}

		oidcClient := &pocketidv1alpha1.PocketIDOIDCClient{}
		if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, oidcClient); err != nil {
			return nil, fmt.Errorf("get OIDC client %s: %w", ref.Name, err)
		}

		if !IsResourceReady(oidcClient.Status.Conditions) {
			return nil, fmt.Errorf("OIDC client %s is not ready (Ready condition not True)", ref.Name)
		}

		if oidcClient.Status.ClientID == "" {
			return nil, fmt.Errorf("OIDC client %s has no ClientID in status", ref.Name)
		}

		clientIDs = append(clientIDs, oidcClient.Status.ClientID)
	}

	return clientIDs, nil
}

// ResolveUserGroupReferences resolves user group references to Pocket-ID group IDs.
// A ref naming a PocketIDUserGroup CR is read from the cluster; a groupName/groupID
// ref names a group directly in Pocket-ID and is resolved through lookup, which may be nil
// when there are none.
func ResolveUserGroupReferences(
	ctx context.Context,
	c client.Client,
	lookup *pocketid.Client,
	refs []pocketidv1alpha1.NamespacedUserGroupReference,
	defaultNamespace string,
) ([]string, error) {
	groupIDs := make([]string, 0, len(refs))

	for _, ref := range refs {
		var id string
		var err error

		switch {
		case ref.GroupID != "":
			id, err = lookupUserGroupByID(ctx, lookup, ref.GroupID)
		case ref.GroupName != "":
			id, err = lookupUserGroupByName(ctx, lookup, ref.GroupName)
		case ref.Name != "":
			id, err = userGroupCRGroupID(ctx, c, ref, defaultNamespace)
		default:
			err = fmt.Errorf("user group reference must set one of name, groupName, or groupID")
		}
		if err != nil {
			return nil, err
		}

		groupIDs = append(groupIDs, id)
	}

	return groupIDs, nil
}

// userGroupCRGroupID returns the Pocket-ID group ID a PocketIDUserGroup CR resolved to.
func userGroupCRGroupID(
	ctx context.Context,
	c client.Client,
	ref pocketidv1alpha1.NamespacedUserGroupReference,
	defaultNamespace string,
) (string, error) {
	namespace := ref.Namespace
	if namespace == "" {
		namespace = defaultNamespace
	}

	group := &pocketidv1alpha1.PocketIDUserGroup{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: ref.Name}, group); err != nil {
		return "", fmt.Errorf("get user group %s: %w", ref.Name, err)
	}

	if !IsResourceReady(group.Status.Conditions) {
		return "", fmt.Errorf("user group %s is not ready (Ready condition not True)", ref.Name)
	}

	if group.Status.GroupID == "" {
		return "", fmt.Errorf("user group %s has no GroupID in status", ref.Name)
	}

	return group.Status.GroupID, nil
}

// lookupUserGroupByName resolves a Pocket-ID group name to its ID. The search is
// server-side and paginated, so only an exact name match is accepted.
func lookupUserGroupByName(ctx context.Context, lookup *pocketid.Client, name string) (string, error) {
	if lookup == nil {
		return "", fmt.Errorf("cannot resolve user group %q by name without a Pocket-ID client", name)
	}

	for group, err := range lookup.SearchUserGroups(ctx, name) {
		if err != nil {
			return "", fmt.Errorf("list user groups matching %q: %w", name, err)
		}
		if group.Name == name {
			return group.ID, nil
		}
	}

	return "", fmt.Errorf("%w: no group named %q", ErrUserGroupNotFound, name)
}

// lookupUserGroupByID confirms the group exists. Pocket-ID accepts unknown IDs on the
// allowed-groups write without error, so an unchecked ID would leave the client
// group-restricted with nothing attached while still reporting Ready.
func lookupUserGroupByID(ctx context.Context, lookup *pocketid.Client, id string) (string, error) {
	if lookup == nil {
		return "", fmt.Errorf("cannot resolve user group %q by ID without a Pocket-ID client", id)
	}

	group, err := pid.Decode[pid.UserGroupDto](lookup.GetUserGroupByID(ctx, id))
	if err != nil {
		if pocketid.IsNotFoundError(err) {
			return "", fmt.Errorf("%w: no group with ID %q", ErrUserGroupNotFound, id)
		}
		return "", fmt.Errorf("get user group %s: %w", id, err)
	}

	return group.ID, nil
}

// ClaimMappingPolicyRef returns the PocketIDClaimMappingPolicy CR the OIDC client references, if any.
func ClaimMappingPolicyRef(oidcClient *pocketidv1alpha1.PocketIDOIDCClient) (client.ObjectKey, bool) {
	ref := oidcClient.Spec.ClaimMappingPolicyRef
	if ref == nil || ref.Name == "" {
		return client.ObjectKey{}, false
	}
	namespace := ref.Namespace
	if namespace == "" {
		namespace = oidcClient.Namespace
	}
	return client.ObjectKey{Namespace: namespace, Name: ref.Name}, true
}

// ResolveClaimMappingPolicyID returns the Pocket-ID ID of the policy the OIDC client references,
// or "" for the instance's default policy. A policyID is passed through as is: Pocket-ID rejects
// an unknown one on the client write.
func ResolveClaimMappingPolicyID(ctx context.Context, c client.Client, lookup *pocketid.Client, oidcClient *pocketidv1alpha1.PocketIDOIDCClient) (string, error) {
	ref := oidcClient.Spec.ClaimMappingPolicyRef
	switch {
	case ref == nil:
		return "", nil
	case ref.PolicyID != "":
		return ref.PolicyID, nil
	case ref.PolicyName == pocketid.BuiltInClaimMappingPolicyName:
		// The built-in policy's ID is fixed, so another policy given its name can't make it ambiguous.
		return pocketid.BuiltInClaimMappingPolicyID, nil
	case ref.PolicyName != "":
		ids, err := ClaimMappingPolicyIDsNamed(ctx, lookup, ref.PolicyName)
		if err != nil {
			return "", err
		}
		if len(ids) != 1 {
			return "", fmt.Errorf("%d claim mapping policies are named %q, expected exactly one", len(ids), ref.PolicyName)
		}
		return ids[0], nil
	}

	key, _ := ClaimMappingPolicyRef(oidcClient)
	policy := &pocketidv1alpha1.PocketIDClaimMappingPolicy{}
	if err := c.Get(ctx, key, policy); err != nil {
		return "", fmt.Errorf("get claim mapping policy %s: %w", key.Name, err)
	}
	if !IsResourceReady(policy.Status.Conditions) || policy.Status.PolicyID == "" {
		return "", fmt.Errorf("claim mapping policy %s is not ready", key.Name)
	}
	return policy.Status.PolicyID, nil
}

// ClaimMappingPolicyIDsNamed returns the IDs of the Pocket-ID claim mapping policies named
// exactly name, which needn't be unique. The search is server-side and paginated.
func ClaimMappingPolicyIDsNamed(ctx context.Context, lookup *pocketid.Client, name string) ([]string, error) {
	var ids []string
	for policy, err := range pid.All[pid.OIDCClaimMappingPolicyMetadataDto](func(page int) (*http.Response, error) {
		return lookup.ListOIDCClaimMappingPolicies(ctx, &pid.ListOIDCClaimMappingPoliciesParams{Search: &name, PaginationPage: &page})
	}) {
		if err != nil {
			return nil, fmt.Errorf("list claim mapping policies matching %q: %w", name, err)
		}
		if policy.Name == name {
			ids = append(ids, policy.ID)
		}
	}
	return ids, nil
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
