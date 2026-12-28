/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NamespacedUserGroupReference selects a Pocket-ID user group, either by the PocketIDUserGroup CR that manages it or, for groups managed outside this cluster, by their name or ID in Pocket-ID. Set all to select every user instead.
// +kubebuilder:validation:XValidation:rule="(has(self.name) ? 1 : 0) + (has(self.groupName) ? 1 : 0) + (has(self.groupID) ? 1 : 0) + (has(self.all) ? 1 : 0) == 1",message="exactly one of name, groupName, groupID, or all must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.namespace) || has(self.name)",message="namespace may only be set together with name"
type NamespacedUserGroupReference struct {
	// Name is the name of the PocketIDUserGroup CR
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`

	// Namespace is the namespace of the PocketIDUserGroup CR.
	// Defaults to the PocketIDOIDCClient namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// GroupName is the name of an existing user group in Pocket-ID, for groups not managed by a PocketIDUserGroup in this cluster.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=255
	// +optional
	GroupName string `json:"groupName,omitempty"`

	// GroupID is the Pocket-ID ID of an existing user group, for groups not managed by a PocketIDUserGroup in this cluster.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +optional
	GroupID string `json:"groupID,omitempty"`

	// All gives every user access, even if a PocketIDUserGroup lists the client. It must be the only entry.
	// +kubebuilder:validation:Enum=true
	// +optional
	All bool `json:"all,omitempty"`
}

// NamespacedOIDCClientReference references a PocketIDOIDCClient by name and namespace.
type NamespacedOIDCClientReference struct {
	// Name is the name of the PocketIDOIDCClient CR.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Namespace is the namespace of the PocketIDOIDCClient CR.
	// Defaults to the referencing resource's namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// NamespacedAPIReference references a PocketIDAPI by name and namespace.
type NamespacedAPIReference struct {
	// Name is the name of the PocketIDAPI CR.
	// +kubebuilder:validation:Required
	Name string `json:"name"`

	// Namespace is the namespace of the PocketIDAPI CR.
	// Defaults to the referencing resource's namespace.
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// NamespacedClaimMappingPolicyReference selects a Pocket-ID claim mapping policy, either by the PocketIDClaimMappingPolicy CR that manages it or, for policies managed outside this cluster, by its name or ID in Pocket-ID.
// +kubebuilder:validation:XValidation:rule="(has(self.name) ? 1 : 0) + (has(self.policyName) ? 1 : 0) + (has(self.policyID) ? 1 : 0) == 1",message="exactly one of name, policyName, or policyID must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.namespace) || has(self.name)",message="namespace may only be set together with name"
type NamespacedClaimMappingPolicyReference struct {
	// Name is the name of the PocketIDClaimMappingPolicy CR.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	Name string `json:"name,omitempty"`

	// Namespace is the namespace of the PocketIDClaimMappingPolicy CR.
	// Defaults to the referencing resource's namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// PolicyName is the name of an existing claim mapping policy in Pocket-ID, for policies not managed by a PocketIDClaimMappingPolicy in this cluster. It must match exactly one policy, except "Built-in Policy", which always selects the built-in policy.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=255
	// +optional
	PolicyName string `json:"policyName,omitempty"`

	// PolicyID is the Pocket-ID ID of an existing claim mapping policy, for policies not managed by a PocketIDClaimMappingPolicy in this cluster.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	// +optional
	PolicyID string `json:"policyID,omitempty"`
}

// OIDCClientAPIAccess grants a client scoped permissions on a referenced PocketIDAPI, or on the built-in Pocket ID API.
// Permissions are referenced by their key and the operator resolves them to Pocket-ID permission IDs.
// The access flags grant a flow that selects no permissions, so setting one to false alongside a permission list is rejected rather than silently ignoring the list.
// +kubebuilder:validation:XValidation:rule="has(self.apiRef) != (has(self.builtIn) && self.builtIn)",message="exactly one of apiRef and builtIn must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.delegatedAccess) || self.delegatedAccess || !has(self.delegatedPermissions) || size(self.delegatedPermissions) == 0",message="delegatedAccess: false conflicts with delegatedPermissions; drop the permissions to revoke the flow, or remove the flag to grant them"
// +kubebuilder:validation:XValidation:rule="!has(self.clientAccess) || self.clientAccess || !has(self.clientPermissions) || size(self.clientPermissions) == 0",message="clientAccess: false conflicts with clientPermissions; drop the permissions to revoke the flow, or remove the flag to grant them"
type OIDCClientAPIAccess struct {
	// APIRef references the PocketIDAPI granting access.
	// +optional
	APIRef NamespacedAPIReference `json:"apiRef,omitzero"`

	// BuiltIn grants access to the built-in Pocket ID API, whose resource is <appUrl>/api and whose permissions are Pocket ID's own scopes, e.g. "users:read".
	// +optional
	BuiltIn bool `json:"builtIn,omitempty"`

	// DelegatedPermissions are permission keys granted for the user-delegated (authorization code) flow, where the client acts on behalf of a user.
	// +optional
	DelegatedPermissions []string `json:"delegatedPermissions,omitempty"`

	// ClientPermissions are permission keys granted for the client-credentials (machine-to-machine) flow. These require a confidential client.
	// +optional
	ClientPermissions []string `json:"clientPermissions,omitempty"`

	// DelegatedAccess grants the user-delegated flow even with no permissions selected, e.g. a client requesting a resource that doesn't need any scopes.
	// Defaults to true when delegatedPermissions is non-empty.
	// +optional
	DelegatedAccess *bool `json:"delegatedAccess,omitempty"`

	// ClientAccess grants the client-credentials flow even with no permissions selected.
	// Defaults to true when clientPermissions is non-empty, and requires a confidential client.
	// +optional
	ClientAccess *bool `json:"clientAccess,omitempty"`
}

// OIDCClientFederatedIdentity defines a federated identity for OIDC client credentials.
type OIDCClientFederatedIdentity struct {
	// Issuer is the OIDC issuer for the identity.
	// +optional
	Issuer string `json:"issuer,omitempty"`

	// Subject is the subject for the identity.
	// +optional
	Subject string `json:"subject,omitempty"`

	// Audience is the audience for the identity.
	// +optional
	Audience string `json:"audience,omitempty"`

	// JWKS is the URL of the identity's JWKS. Defaults to the issuer's /.well-known/jwks.json.
	// +optional
	JWKS string `json:"jwks,omitempty"`

	// PublicKeys are the keys that verify the identity's assertions, used instead of a JWKS URL.
	// +optional
	PublicKeys []OIDCClientPublicKey `json:"publicKeys,omitempty"`

	// ReplayProtection requires client assertions to carry a jti and rejects replays.
	// +kubebuilder:default=false
	// +optional
	ReplayProtection bool `json:"replayProtection,omitempty"`
}

// OIDCClientPublicKey is a public key given inline or read from a ConfigMap or Secret.
// +kubebuilder:validation:XValidation:rule="has(self.value) != has(self.valueFrom)",message="exactly one of value or valueFrom must be set"
type OIDCClientPublicKey struct {
	// Value is a JWK.
	// +kubebuilder:validation:Type=object
	// +optional
	Value *apiextensionsv1.JSON `json:"value,omitempty"`

	// ValueFrom reads a JWK, or a JWKS whose keys are all used, from a ConfigMap or Secret.
	// It is re-read on every reconcile, so key rotation is picked up on the next resync.
	// +optional
	ValueFrom *OIDCClientPublicKeySource `json:"valueFrom,omitempty"`
}

// OIDCClientPublicKeySource selects the ConfigMap or Secret key holding a JWK or JWKS.
// +kubebuilder:validation:XValidation:rule="has(self.configMapKeyRef) != has(self.secretKeyRef)",message="exactly one of configMapKeyRef or secretKeyRef must be set"
type OIDCClientPublicKeySource struct {
	// +optional
	ConfigMapKeyRef *corev1.ConfigMapKeySelector `json:"configMapKeyRef,omitempty"`

	// +optional
	SecretKeyRef *corev1.SecretKeySelector `json:"secretKeyRef,omitempty"`
}

// OIDCClientSecretSpec defines how credentials should be stored in a Secret.
type OIDCClientSecretSpec struct {
	// Enabled controls whether to create a secret with OIDC client credentials.
	// If false, no secret will be created. Defaults to true.
	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Name is the name of the secret to create. Defaults to metadata.name + "-oidc-credentials"
	// +optional
	Name string `json:"name,omitempty"`

	// StoreClientSecret controls whether the operator manages the client secret.
	// When false, a client created by the operator still gets its initial secret minted and stored, while an adopted client keeps its externally-managed secret and the Secret omits the client_secret key.
	// +kubebuilder:default=true
	// +optional
	StoreClientSecret *bool `json:"storeClientSecret,omitempty"`

	// Keys allows customization of the secret keys for each credential field.
	// +optional
	Keys *OIDCClientSecretKeys `json:"keys,omitempty"`

	// AdditionalLabels allows setting custom labels on the secret created by the PocketIDOIDCClient custom resource
	// +optional
	AdditionalLabels map[string]string `json:"additionalLabels,omitempty"`

	// AdditionalAnnotations allows setting custom annotations on the secret created by the PocketIDOIDCClient custom resource.
	// Operator-managed annotations take precedence and cannot be overridden.
	// +optional
	AdditionalAnnotations map[string]string `json:"additionalAnnotations,omitempty"`
}

// OIDCClientSecretKeys defines customizable keys for secret data fields.
type OIDCClientSecretKeys struct {
	// ClientID is the key name for the OIDC client ID.
	// +kubebuilder:default="client_id"
	// +optional
	ClientID string `json:"clientID,omitempty"`

	// ClientSecret is the key name for the OIDC client secret.
	// +kubebuilder:default="client_secret"
	// +optional
	ClientSecret string `json:"clientSecret,omitempty"`

	// IssuerURL is the key name for the OIDC issuer URL.
	// +kubebuilder:default="issuer_url"
	// +optional
	IssuerURL string `json:"issuerUrl,omitempty"`

	// CallbackURLs is the key name for the callback URLs.
	// +kubebuilder:default="callback_urls"
	// +optional
	CallbackURLs string `json:"callbackUrls,omitempty"`

	// LogoutCallbackURLs is the key name for the logout callback URLs.
	// +kubebuilder:default="logout_callback_urls"
	// +optional
	LogoutCallbackURLs string `json:"logoutCallbackUrls,omitempty"`

	// DiscoveryURL is the key name for the OIDC discovery URL.
	// +kubebuilder:default="discovery_url"
	// +optional
	DiscoveryURL string `json:"discoveryUrl,omitempty"`

	// AuthorizationURL is the key name for the OIDC authorization endpoint URL.
	// +kubebuilder:default="authorization_url"
	// +optional
	AuthorizationURL string `json:"authorizationUrl,omitempty"`

	// TokenURL is the key name for the OIDC token endpoint URL.
	// +kubebuilder:default="token_url"
	// +optional
	TokenURL string `json:"tokenUrl,omitempty"`

	// UserinfoURL is the key name for the OIDC userinfo endpoint URL.
	// +kubebuilder:default="userinfo_url"
	// +optional
	UserinfoURL string `json:"userinfoUrl,omitempty"`

	// JwksURL is the key name for the OIDC JWKS (JSON Web Key Set) endpoint URL.
	// +kubebuilder:default="jwks_url"
	// +optional
	JwksURL string `json:"jwksUrl,omitempty"`

	// EndSessionURL is the key name for the OIDC end session (logout) endpoint URL.
	// +kubebuilder:default="end_session_url"
	// +optional
	EndSessionURL string `json:"endSessionUrl,omitempty"`

	// RevocationURL is the key name for the OIDC token revocation endpoint URL (Pocket ID 3.5+).
	// +kubebuilder:default="revocation_url"
	// +optional
	RevocationURL string `json:"revocationUrl,omitempty"`

	// Resource is the key name for the audience to request tokens for, taken from the APIs in apiAccess. It also prefixes the per-API key "<resource>_<apiRef.name>".
	// +kubebuilder:default="resource"
	// +optional
	Resource string `json:"resource,omitempty"`

	// Scopes is the key name for the space-delimited scopes apiAccess grants the client-credentials flow. It also prefixes the per-API key "<scopes>_<apiRef.name>".
	// +kubebuilder:default="scopes"
	// +optional
	Scopes string `json:"scopes,omitempty"`
}

// OIDCClientLogoSpec configures logo URLs for the OIDC client.
// Logo URLs support template substitution with {{name}} replaced by the resolved logo name (nameOverride, or metadata.name).
// Unrelated to the instance's spec.ui.iconLibraryUrl, which only feeds the admin UI's logo picker.
type OIDCClientLogoSpec struct {
	// AutoGenerate controls whether to auto-generate logo URLs from templates when logoUrl/darkLogoUrl are not explicitly set in this struct.
	// If not set, defaults to the AUTOGENERATE_LOGOS env var on the operator, which defaults to true.
	// +optional
	AutoGenerate *bool `json:"autoGenerate,omitempty"`

	// NameOverride overrides the logo name used in template substitution.
	// Defaults to metadata.name.
	// +optional
	NameOverride string `json:"nameOverride,omitempty"`

	// LogoURL is the URL template for the light logo. Use {{name}} as a placeholder for the logo name.
	// Defaults to the DEFAULT_LOGO_URL env var on the operator.
	// +optional
	LogoURL string `json:"logoUrl,omitempty"`

	// DarkLogoURL is the URL template for the dark logo. Use {{name}} as a placeholder for the logo name.
	// Defaults to the DEFAULT_DARK_LOGO_URL env var on the operator.
	// +optional
	DarkLogoURL string `json:"darkLogoUrl,omitempty"`
}

// SCIMSpec configures SCIM provisioning for the OIDC client. Pocket ID will push user/group changes to the given endpoint.
type SCIMSpec struct {
	// Endpoint is the URL of the external SCIM service provider.
	// +kubebuilder:validation:Required
	Endpoint string `json:"endpoint"`

	// TokenSecretRef references a Kubernetes Secret key containing the bearer token used to authenticate with the SCIM endpoint.
	// If omitted, no Authorization header is sent.
	// +optional
	TokenSecretRef *corev1.SecretKeySelector `json:"tokenSecretRef,omitempty"`

	// SkipCertVerify skips TLS certificate verification for the SCIM endpoint.
	// +optional
	SkipCertVerify bool `json:"skipCertVerify,omitempty"`

	// SkipGroups syncs only users to the SCIM endpoint, leaving groups out.
	// +optional
	SkipGroups bool `json:"skipGroups,omitempty"`

	// Disabled keeps the SCIM service provider configured but stops Pocket ID from syncing to it.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
}

// PocketIDOIDCClientSpec defines the desired state of PocketIDOIDCClient
// +kubebuilder:validation:XValidation:rule="has(self.clientID) == has(oldSelf.clientID) && (!has(self.clientID) || self.clientID == oldSelf.clientID)",message="clientID is immutable"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretRotation) || !self.clientSecretRotation.enabled || !has(self.secret) || !has(self.secret.storeClientSecret) || self.secret.storeClientSecret",message="clientSecretRotation cannot be enabled when secret.storeClientSecret is false"
// +kubebuilder:validation:XValidation:rule="!self.isPublic || !has(self.apiAccess) || self.apiAccess.all(a, (!has(a.clientPermissions) || size(a.clientPermissions) == 0) && (!has(a.clientAccess) || !a.clientAccess))",message="clientPermissions and clientAccess require a confidential client (isPublic must be false)"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretRef) || !self.isPublic",message="clientSecretRef requires a confidential client (isPublic must be false)"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretRef) || !has(self.clientSecretRotation) || !self.clientSecretRotation.enabled",message="clientSecretRotation cannot be enabled when clientSecretRef is set"
// +kubebuilder:validation:XValidation:rule="!has(self.clientID) || self.clientID.startsWith('https://') || self.clientID.size() <= 128",message="clientID must be at most 128 characters unless it is a client ID metadata document URL"
// +kubebuilder:validation:XValidation:rule="!(has(self.clientID) && self.clientID.startsWith('https://')) || (!has(self.name) && !has(self.callbackUrls) && !has(self.logoutCallbackUrls) && !has(self.backchannelLogoutUrl) && !has(self.federatedIdentities) && !self.isPublic && !self.pkceEnabled)",message="name, callbackUrls, logoutCallbackUrls, backchannelLogoutUrl, federatedIdentities, isPublic, and pkceEnabled are owned by the client ID metadata document and must not be set on a CIMD client"
// +kubebuilder:validation:XValidation:rule="!(has(self.clientID) && self.clientID.startsWith('https://')) || (!has(self.clientSecretRef) && (!has(self.clientSecretRotation) || !self.clientSecretRotation.enabled))",message="a CIMD client is always public and has no client secret, so clientSecretRef and clientSecretRotation are not supported"
// +kubebuilder:validation:XValidation:rule="!(has(self.clientID) && self.clientID.startsWith('https://')) || !has(self.apiAccess) || self.apiAccess.all(a, (!has(a.clientPermissions) || size(a.clientPermissions) == 0) && (!has(a.clientAccess) || !a.clientAccess))",message="clientPermissions and clientAccess require a confidential client, and a CIMD client is always public"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretOverlap) || !has(self.clientSecretRotation) || !has(self.clientSecretRotation.interval) || duration(self.clientSecretOverlap) <= duration(self.clientSecretRotation.interval)",message="clientSecretOverlap must not exceed clientSecretRotation.interval"
// +kubebuilder:validation:XValidation:rule="!has(self.clientSecretOverlap) || !self.isPublic",message="clientSecretOverlap requires a confidential client (isPublic must be false)"
type PocketIDOIDCClientSpec struct {
	// Name of the oidc client to create in Pocket ID. If omitted, defaults to metadata.name of the oidcclient resource.
	// +optional
	Name string `json:"name,omitempty"`

	// Notes about the client, visible only to admins. Notes set outside the operator are overwritten.
	// +kubebuilder:validation:MaxLength=5000
	// +optional
	Notes string `json:"notes,omitempty"`

	// InstanceSelector selects the PocketIDInstance to reconcile against.
	// If omitted, the controller expects exactly one instance in the cluster.
	// +optional
	InstanceSelector *metav1.LabelSelector `json:"instanceSelector,omitempty"`

	// ClientID is the optional OIDC client ID to use instead of a generated one. The Client ID is immutable and cannot be changed once the oidc client is created.
	// An https:// URL marks the client as an OAuth Client ID Metadata Document (CIMD) client, which the operator adopts but never creates and only partially manages.
	// +kubebuilder:validation:MinLength=2
	// +kubebuilder:validation:MaxLength=512
	// +optional
	ClientID string `json:"clientID,omitempty"`

	// Callback URLs for the client. Pocket-ID only redirects to registered URLs; unset clears any set outside the operator.
	// +optional
	// +listType=set
	CallbackURLs []string `json:"callbackUrls,omitempty"`

	// Logout callback URLs for the client. Unset clears any set outside the operator.
	// +optional
	// +listType=set
	LogoutCallbackURLs []string `json:"logoutCallbackUrls,omitempty"`

	// Back-channel logout URL Pocket-ID notifies when a user's session for the client ends.
	// +optional
	BackchannelLogoutURL string `json:"backchannelLogoutUrl,omitempty"`

	// Launch URL for the client. Used in the "apps" dashboard in the Pocket-ID ui.
	// +optional
	LaunchURL string `json:"launchUrl,omitempty"`

	// Logo configures logo URLs for the OIDC client with template support.
	// +optional
	Logo *OIDCClientLogoSpec `json:"logo,omitempty"`

	// Indicates if the client is public (no client secret).
	// +kubebuilder:default=false
	// +optional
	IsPublic bool `json:"isPublic,omitempty"`

	// Enables PKCE for the client.
	// +kubebuilder:default=false
	// +optional
	PKCEEnabled bool `json:"pkceEnabled,omitempty"`

	// Requires reauthentication on login.
	// +kubebuilder:default=false
	// +optional
	RequiresReauthentication bool `json:"requiresReauthentication,omitempty"`

	// Requires the client to use pushed authorization requests (PAR).
	// +kubebuilder:default=false
	// +optional
	RequiresPushedAuthorizationRequests bool `json:"requiresPushedAuthorizationRequests,omitempty"`

	// Skips the consent screen on initial authorization for this client.
	// +kubebuilder:default=false
	// +optional
	SkipConsent bool `json:"skipConsent,omitempty"`

	// Allows the device code grant for this client.
	// +kubebuilder:default=true
	// +optional
	DeviceCodeEnabled *bool `json:"deviceCodeEnabled,omitempty"`

	// How long access tokens issued to this client stay valid, in minutes.
	// +kubebuilder:default=60
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=525600
	// +optional
	AccessTokenDurationMinutes int64 `json:"accessTokenDurationMinutes,omitempty"`

	// How long refresh tokens issued to this client stay valid, in minutes.
	// +kubebuilder:default=43200
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=525600
	// +optional
	RefreshTokenDurationMinutes int64 `json:"refreshTokenDurationMinutes,omitempty"`

	// Algorithm that signs this client's tokens, for example RS256, PS256, ES256, ES384, ML-DSA-65, or ML-DSA-87. When unset, the instance's default key signs them.
	// +optional
	TokenSigningAlg string `json:"tokenSigningAlg,omitempty"`

	// FederatedIdentities configures JWT assertion identities.
	// +optional
	FederatedIdentities []OIDCClientFederatedIdentity `json:"federatedIdentities,omitempty"`

	// AllowedUserGroups restricts access to the listed user groups.
	// Each entry names either a PocketIDUserGroup CR or, for groups managed outside this cluster, an existing Pocket-ID group by name or ID.
	// Nobody has access until a group is listed here or a PocketIDUserGroup lists this client in its allowedOIDCClients. Use "all: true" to give every user access.
	// +kubebuilder:validation:XValidation:rule="size(self) <= 1 || !self.exists(r, has(r.all))",message="all must be the only entry"
	// +optional
	AllowedUserGroups []NamespacedUserGroupReference `json:"allowedUserGroups,omitempty"`

	// APIAccess grants this client permission to request scoped access on the referenced PocketIDAPIs or the built-in Pocket ID API. The operator owns all of the client's grants: access granted outside the operator is revoked.
	// +kubebuilder:validation:MaxItems=100
	// +optional
	APIAccess []OIDCClientAPIAccess `json:"apiAccess,omitempty"`

	// ClaimMappingPolicyRef selects the claim mapping policy that releases this client's claims, either a PocketIDClaimMappingPolicy CR or an existing Pocket-ID policy by name or ID. When unset, the client uses the instance's default policy.
	// +optional
	ClaimMappingPolicyRef *NamespacedClaimMappingPolicyReference `json:"claimMappingPolicyRef,omitempty"`

	// Secret defines how OIDC client credentials should be stored in a Kubernetes Secret.
	// +optional
	Secret *OIDCClientSecretSpec `json:"secret,omitempty"`

	// SCIM configures SCIM provisioning for this OIDC client. The operator syncs users and groups to the endpoint every reconcile, and the client is only Ready once the sync succeeds.
	// +optional
	SCIM *SCIMSpec `json:"scim,omitempty"`

	// ClientSecretRotation configures automatic, scheduled regeneration of the client secret.
	// When unset the secret is only regenerated on create/adopt, on self-heal, or when the regenerate-client-secret annotation is set.
	// +optional
	ClientSecretRotation *ClientSecretRotation `json:"clientSecretRotation,omitempty"`

	// ClientSecretRef references a Kubernetes Secret key holding the client secret to set in Pocket-ID, instead of letting the operator generate one. The value must be at least 16 printable ASCII characters.
	// While set, the operator never generates or rotates the secret.
	// +optional
	ClientSecretRef *corev1.SecretKeySelector `json:"clientSecretRef,omitempty"`

	// ClientSecretOverlap is how long the client-secret a replacement supersedes stays valid in Pocket-ID, giving consumers time to rollout and pick up the new one.
	// When unset or zero the previous secret is deleted as soon as the replacement is stored, so exactly one secret is ever valid.
	// Must not exceed 168h, nor clientSecretRotation.interval if set.
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) <= duration('168h')",message="clientSecretOverlap must not exceed 168h (7 days)"
	ClientSecretOverlap *metav1.Duration `json:"clientSecretOverlap,omitempty"`
}

// RotationWindow restricts rotations to a recurring time window.
type RotationWindow struct {
	// Opens is a standard 5-field cron expression (e.g. "0 1 * * *" for 1am daily, local TZ).
	// +kubebuilder:validation:Required
	Opens string `json:"opens"`

	// ClosesAfter is how long the window stays open after each cron fire. Minimum 5m.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('5m')",message="closesAfter must be at least 5m"
	ClosesAfter metav1.Duration `json:"closesAfter"`
}

// ClientSecretRotation configures automatic, scheduled regeneration of the OIDC client secret.
// When enabled, a rotation trigger is required: set interval, window (secret rotates once per window opening), or both (interval-driven, confined to the window). Instance-wide min-spacing is honored in every mode.
// +kubebuilder:validation:XValidation:rule="!self.enabled || has(self.interval) || has(self.window)",message="enabled rotation requires interval, window, or both"
// +kubebuilder:validation:XValidation:rule="!has(self.window) || !has(self.interval) || duration(self.window.closesAfter) <= duration(self.interval)",message="window.closesAfter must not exceed interval"
type ClientSecretRotation struct {
	// Enabled controls whether automatic rotation is active.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// Interval is the minimum time between rotations (e.g. "720h" for 30 days). Must be between 1h and 8760h. When omitted, rotation is driven entirely by window (which then becomes required) and the secret rotates once per window opening.
	// +optional
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1h') && duration(self) <= duration('8760h')",message="interval must be between 1h and 8760h (1 year)"
	Interval *metav1.Duration `json:"interval,omitempty"`

	// Window restricts rotations to a recurring maintenance window. When interval is set, rotations fire as soon as the interval and global min-spacing are satisfied, confined to the window when one is configured.
	// When interval is omitted, the window opening is the trigger and the secret rotates once per opening subject to min-spacing.
	// +optional
	Window *RotationWindow `json:"window,omitempty"`
}

// PocketIDOIDCClientStatus defines the observed state of PocketIDOIDCClient.
type PocketIDOIDCClientStatus struct {
	// ClientID is the ID assigned by Pocket-ID.
	// +optional
	ClientID string `json:"clientID,omitempty"`

	// Name is the resolved name from Pocket-ID.
	// +optional
	Name string `json:"name,omitempty"`

	// ClientType is how the client was registered in Pocket-ID: "standard" or "cimd".
	// For a "cimd" client the operator manages only the fields Pocket-ID persists on an admin update; the rest are owned by its OAuth Client ID Metadata Document.
	// +optional
	ClientType string `json:"clientType,omitempty"`

	// CallbackURLs are the current callback URLs from Pocket-ID
	// +optional
	CallbackURLs []string `json:"callbackUrls,omitempty"`

	// LogoutCallbackURLs are the current logout callback URLs from Pocket-ID
	// +optional
	LogoutCallbackURLs []string `json:"logoutCallbackUrls,omitempty"`

	// AllowedUserGroupIDs are the resolved group IDs assigned to the client
	// +optional
	AllowedUserGroupIDs []string `json:"allowedUserGroupIDs,omitempty"`

	// CIMDGrantedAPIs are the resources of APIs reachable through their cimdAccess setting rather than this client's own grant; revoke it on the PocketIDAPI, not via spec.apiAccess. Only populated for cimd clients.
	// +optional
	CIMDGrantedAPIs []string `json:"cimdGrantedAPIs,omitempty"`

	// BuiltInAPIResource is the built-in Pocket ID API's resource, as Pocket-ID reports it, while spec.apiAccess grants it. It is the audience the client requests tokens for.
	// +optional
	BuiltInAPIResource string `json:"builtInAPIResource,omitempty"`

	// PKCESupported indicates Pocket-ID observed the client using PKCE during an authorization flow while spec.pkceEnabled is false, signalling PKCE can be enabled.
	// +optional
	PKCESupported *bool `json:"pkceSupported,omitempty"`

	// LogoURL is the light logo URL the operator last successfully applied to Pocket-ID.
	// +optional
	LogoURL string `json:"logoUrl,omitempty"`

	// LogoReachable reports whether Pocket-ID could fetch and store the light logo from the URL the spec resolves to.
	// +optional
	LogoReachable *bool `json:"logoReachable,omitempty"`

	// DarkLogoURL is the dark logo URL the operator last successfully applied to Pocket-ID.
	// +optional
	DarkLogoURL string `json:"darkLogoUrl,omitempty"`

	// DarkLogoReachable reports whether Pocket-ID could fetch and store the dark logo from the URL the spec resolves to.
	// +optional
	DarkLogoReachable *bool `json:"darkLogoReachable,omitempty"`

	// ClaimMappingPolicyID is the Pocket-ID ID of the claim mapping policy assigned to the client, or empty when it uses the instance's default policy.
	// +optional
	ClaimMappingPolicyID string `json:"claimMappingPolicyID,omitempty"`

	// SCIMProviderID is the pocket-id ID of the SCIM service provider for this client, if configured.
	// +optional
	SCIMProviderID string `json:"scimProviderID,omitempty"`

	// Conditions represent the current state of the PocketIDOIDCClient resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastRotatedAt is the time the operator last generated a client secret. It is informational: rotation is scheduled from the credentials Secret's pocketid.internal/last-rotated-at annotation.
	// +optional
	LastRotatedAt *metav1.Time `json:"lastRotatedAt,omitempty"`

	// ClientSecretSourceVersion identifies the spec.clientSecretRef source last pushed to Pocket-ID. Pocket-ID stores the secret hashed and never returns it, so this is how the operator detects that the referenced Secret changed and needs pushing again.
	// +optional
	ClientSecretSourceVersion string `json:"clientSecretSourceVersion,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=oidcclient
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PocketIDOIDCClient is the Schema for the pocketidoidcclients API
type PocketIDOIDCClient struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of PocketIDOIDCClient
	// +optional
	Spec PocketIDOIDCClientSpec `json:"spec,omitempty"`

	// status defines the observed state of PocketIDOIDCClient
	// +optional
	Status PocketIDOIDCClientStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PocketIDOIDCClientList contains a list of PocketIDOIDCClient
type PocketIDOIDCClientList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []PocketIDOIDCClient `json:"items"`
}
