package common

import (
	"errors"
	"time"
)

const (
	// Requeue is the standard requeue delay for consistent error handling across controllers
	Requeue = 5 * time.Second

	// RequeueImmediate is the delay used to re-reconcile as soon as practical after the
	// controller itself changed state
	RequeueImmediate = 100 * time.Millisecond

	// OIDCClientAllowedGroupIndexKey is the index key for OIDC client allowed groups
	OIDCClientAllowedGroupIndexKey = "pocketidoidcclient.allowedGroup"

	// UserGroupUserRefIndexKey is the index key for user group user references
	UserGroupUserRefIndexKey = "pocketidusergroup.userRef"

	// UserGroupAllowedOIDCClientIndexKey is the index key for user group allowed OIDC clients
	UserGroupAllowedOIDCClientIndexKey = "pocketidusergroup.allowedOIDCClient"

	// OIDCClientAPIAccessIndexKey is the index key for OIDC clients that reference a PocketIDAPI
	OIDCClientAPIAccessIndexKey = "pocketidoidcclient.apiAccess"

	// OIDCClientClaimMappingPolicyIndexKey is the index key for OIDC clients that reference a PocketIDClaimMappingPolicy
	OIDCClientClaimMappingPolicyIndexKey = "pocketidoidcclient.claimMappingPolicy"

	// ClaimMappingPolicyScopeIndexKey is the index key for the scope keys a PocketIDClaimMappingPolicy releases claims with
	ClaimMappingPolicyScopeIndexKey = "pocketidclaimmappingpolicy.scope"
)

var (
	// ErrAPIClientNotReady indicates the API client cannot be created yet
	ErrAPIClientNotReady = errors.New("api client not ready")
)
