//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/oapi-codegen/nullable"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// sharedInstanceLabels marks the instance created once for the whole suite. Every resource
// selects its instance explicitly, so a spec that needs its own can create one without
// making SelectInstance ambiguous for everyone else: that list is cluster-wide, so a second
// unlabelled instance would break every resource that named none.
var sharedInstanceLabels = map[string]string{"e2e-instance": "shared"}

// Test constants
const (
	instanceName = "e2e-instance"
	instanceNS   = "pocket-id-e2e-test"
	userNS       = "pocket-id-e2e-users"
)

// --- YAML Builders ---

// InstanceOptions configures a PocketIDInstance YAML.
type InstanceOptions struct {
	Name               string
	Namespace          string
	Labels             map[string]string
	Image              string
	PersistenceEnabled *bool
	PersistenceSize    string
	ExistingClaim      string
	// CacheEnabled and CachePath set persistence.cache.enabled and persistence.cache.path.
	CacheEnabled     bool
	CachePath        string
	CIMDURLAllowlist []string
	// EmailOptional sets userManagement.requireUserEmail to false, so users need no email.
	EmailOptional bool
	// RateLimitingDisabled turns off Pocket-ID's rate limits, which every operator request
	// shares since it comes from one IP.
	RateLimitingDisabled bool
	// TLSSecretName makes the instance terminate TLS from that kubernetes.io/tls
	// Secret, which also forces appUrl to https.
	TLSSecretName string
	// NodePort publishes the instance's http port on that node port, which Kind maps to
	// the same port on the host (see setup-test-e2e). Set on the shared instance so the
	// suite can call Pocket-ID's API directly instead of through a pod in the cluster.
	NodePort int
	// FastProbes probes the instance every second instead of waiting out the default probes'
	// delays, for an instance whose pod starts are on a spec's or the suite's critical path.
	FastProbes bool
}

const defaultPocketIDImage = "ghcr.io/pocket-id/pocket-id:v3.5.0@sha256:020da8d8b8c851c068fde0aa57940dd4cf85570d0970288fe6b838870b54b72b"

func pocketIDImage() string {
	if img := os.Getenv("POCKET_ID_IMAGE"); img != "" {
		return img
	}
	return defaultPocketIDImage
}

func (o InstanceOptions) withDefaults() InstanceOptions {
	if o.Name == "" {
		o.Name = instanceName
	}
	if o.Namespace == "" {
		o.Namespace = instanceNS
	}
	if o.Image == "" {
		o.Image = pocketIDImage()
	}
	return o
}

func buildInstanceYAML(opts InstanceOptions) string {
	opts = opts.withDefaults()

	var labels string
	if len(opts.Labels) > 0 {
		labelLines := make([]string, 0, len(opts.Labels))
		for k, v := range opts.Labels {
			labelLines = append(labelLines, fmt.Sprintf("    %s: %s", k, v))
		}
		labels = "  labels:\n" + strings.Join(labelLines, "\n") + "\n"
	}

	var persistence string
	if opts.PersistenceEnabled != nil && *opts.PersistenceEnabled {
		persistence = "    enabled: true\n"
		if opts.ExistingClaim != "" {
			persistence += fmt.Sprintf("    existingClaim: %s\n", opts.ExistingClaim)
		} else if opts.PersistenceSize != "" {
			persistence += fmt.Sprintf("    size: %s\n", opts.PersistenceSize)
		}
	}
	if opts.CacheEnabled || opts.CachePath != "" {
		persistence += fmt.Sprintf("    cache:\n      enabled: %t\n", opts.CacheEnabled)
		if opts.CachePath != "" {
			persistence += fmt.Sprintf("      path: %s\n", opts.CachePath)
		}
	}
	if persistence != "" {
		persistence = "  persistence:\n" + persistence
	}

	var cimd string
	if len(opts.CIMDURLAllowlist) > 0 {
		cimd = "  cimdUrlAllowlist:\n"
		for _, pattern := range opts.CIMDURLAllowlist {
			cimd += fmt.Sprintf("  - %q\n", pattern)
		}
	}
	persistence += cimd
	if opts.EmailOptional {
		persistence += "  userManagement:\n    requireUserEmail: false\n"
	}
	if opts.RateLimitingDisabled {
		persistence += "  rateLimitingDisabled: true\n"
	}

	if opts.NodePort != 0 {
		persistence += fmt.Sprintf(`  serviceTemplate:
    type: NodePort
    ports:
    - name: http
      nodePort: %d
`, opts.NodePort)
	}

	if opts.FastProbes {
		persistence += `  startupProbe:
    httpGet:
      path: /healthz
      port: 1411
    periodSeconds: 1
    failureThreshold: 300
  readinessProbe:
    httpGet:
      path: /healthz
      port: 1411
    periodSeconds: 1
`
	}

	scheme := "http"
	if opts.TLSSecretName != "" {
		scheme = "https"
		persistence += fmt.Sprintf("  tls:\n    secretRef:\n      name: %s\n", opts.TLSSecretName)
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: %s
  namespace: %s
%sspec:
  image: %s
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "%s://%s.%s.svc:1411"
%s`, opts.Name, opts.Namespace, labels, opts.Image, scheme, opts.Name, opts.Namespace, persistence)
}

// UserOptions configures a PocketIDUser YAML.
type UserOptions struct {
	Name              string
	Namespace         string
	UserID            string
	Username          string
	FirstName         string
	LastName          string
	Email             string
	DisplayName       string
	Admin             *bool
	CustomClaims      []CustomClaim
	APIKeys           []APIKeySpec
	UserInfoSecret    string
	LoginCodeOnCreate bool
	InstanceSelector  map[string]string
	Annotations       map[string]string
}

type APIKeySpec struct {
	Name        string
	Description string
	ExpiresAt   string
	Scopes      []string
}

func (o UserOptions) withDefaults() UserOptions {
	if o.Name == "" {
		o.Name = "test-user"
	}
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	if len(o.InstanceSelector) == 0 {
		o.InstanceSelector = sharedInstanceLabels
	}
	return o
}

func buildUserYAML(opts UserOptions) string {
	opts = opts.withDefaults()

	var annotations string
	if len(opts.Annotations) > 0 {
		annotationLines := make([]string, 0, len(opts.Annotations))
		for k, v := range opts.Annotations {
			annotationLines = append(annotationLines, fmt.Sprintf("    %s: \"%s\"", k, v))
		}
		annotations = "  annotations:\n" + strings.Join(annotationLines, "\n") + "\n"
	}

	var spec strings.Builder

	if opts.UserID != "" {
		fmt.Fprintf(&spec, "  userID: %s\n", opts.UserID)
	}
	if opts.Username != "" {
		fmt.Fprintf(&spec, "  username:\n    value: %s\n", opts.Username)
	}
	if opts.FirstName != "" {
		fmt.Fprintf(&spec, "  firstName:\n    value: %s\n", opts.FirstName)
	}
	if opts.LastName != "" {
		fmt.Fprintf(&spec, "  lastName:\n    value: %s\n", opts.LastName)
	}
	if opts.Email != "" {
		fmt.Fprintf(&spec, "  email:\n    value: %s\n", opts.Email)
	}
	if opts.DisplayName != "" {
		fmt.Fprintf(&spec, "  displayName:\n    value: %s\n", opts.DisplayName)
	}
	if opts.Admin != nil {
		fmt.Fprintf(&spec, "  admin: %t\n", *opts.Admin)
	}
	if opts.LoginCodeOnCreate {
		spec.WriteString("  loginCodeOnCreate: true\n")
	}
	if opts.UserInfoSecret != "" {
		fmt.Fprintf(&spec, "  userInfoSecretRef:\n    name: %s\n", opts.UserInfoSecret)
	}
	if len(opts.CustomClaims) > 0 {
		spec.WriteString("  customClaims:\n")
		for _, claim := range opts.CustomClaims {
			fmt.Fprintf(&spec, "  - key: %s\n    value: %s\n", claim.Key, claim.Value)
		}
	}
	spec.WriteString(instanceSelectorYAML(opts.InstanceSelector))
	if len(opts.APIKeys) > 0 {
		spec.WriteString("  apiKeys:\n")
		for _, key := range opts.APIKeys {
			fmt.Fprintf(&spec, "  - name: %s\n", key.Name)
			if key.Description != "" {
				fmt.Fprintf(&spec, "    description: %s\n", key.Description)
			}
			if key.ExpiresAt != "" {
				fmt.Fprintf(&spec, "    expiresAt: %s\n", key.ExpiresAt)
			}
			if key.Scopes != nil {
				fmt.Fprintf(&spec, "    scopes: [%s]\n", strings.Join(key.Scopes, ", "))
			}
		}
	}

	specStr := spec.String()
	if specStr == "" {
		return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDUser
metadata:
  name: %s
  namespace: %s
%s`, opts.Name, opts.Namespace, annotations)
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDUser
metadata:
  name: %s
  namespace: %s
%sspec:
%s`, opts.Name, opts.Namespace, annotations, specStr)
}

// UserGroupOptions configures a PocketIDUserGroup YAML.
type UserGroupOptions struct {
	InstanceSelector   map[string]string
	Name               string
	Namespace          string
	GroupName          string
	FriendlyName       string
	Notes              string
	CustomClaims       []CustomClaim
	UserRefs           []ResourceRef
	Usernames          []string
	UserIds            []string
	AllowedOIDCClients []ResourceRef
}

type CustomClaim struct {
	Key   string
	Value string
}

type ResourceRef struct {
	Name      string
	Namespace string
}

func (o UserGroupOptions) withDefaults() UserGroupOptions {
	if o.Name == "" {
		o.Name = "test-user-group"
	}
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	if o.GroupName == "" {
		o.GroupName = o.Name
	}
	if o.FriendlyName == "" {
		o.FriendlyName = o.GroupName
	}
	if len(o.InstanceSelector) == 0 {
		o.InstanceSelector = sharedInstanceLabels
	}
	return o
}

func buildUserGroupYAML(opts UserGroupOptions) string {
	opts = opts.withDefaults()

	var spec strings.Builder
	fmt.Fprintf(&spec, "  name: %s\n", opts.GroupName)
	fmt.Fprintf(&spec, "  friendlyName: %s\n", opts.FriendlyName)
	if opts.Notes != "" {
		fmt.Fprintf(&spec, "  notes: %q\n", opts.Notes)
	}
	spec.WriteString(instanceSelectorYAML(opts.InstanceSelector))

	if len(opts.CustomClaims) > 0 {
		spec.WriteString("  customClaims:\n")
		for _, claim := range opts.CustomClaims {
			fmt.Fprintf(&spec, "  - key: %s\n    value: %s\n", claim.Key, claim.Value)
		}
	}

	// Build users section if any user specification is provided
	hasUsers := len(opts.UserRefs) > 0 || len(opts.Usernames) > 0 || len(opts.UserIds) > 0
	if hasUsers {
		spec.WriteString("  users:\n")

		if len(opts.UserRefs) > 0 {
			spec.WriteString("    userRefs:\n")
			for _, ref := range opts.UserRefs {
				fmt.Fprintf(&spec, "    - name: %s\n", ref.Name)
				if ref.Namespace != "" {
					fmt.Fprintf(&spec, "      namespace: %s\n", ref.Namespace)
				}
			}
		}

		if len(opts.Usernames) > 0 {
			spec.WriteString("    usernames:\n")
			for _, username := range opts.Usernames {
				fmt.Fprintf(&spec, "    - %s\n", username)
			}
		}

		if len(opts.UserIds) > 0 {
			spec.WriteString("    userIDs:\n")
			for _, userID := range opts.UserIds {
				fmt.Fprintf(&spec, "    - %s\n", userID)
			}
		}
	}

	if len(opts.AllowedOIDCClients) > 0 {
		spec.WriteString("  allowedOIDCClients:\n")
		for _, ref := range opts.AllowedOIDCClients {
			fmt.Fprintf(&spec, "  - name: %s\n", ref.Name)
			if ref.Namespace != "" {
				fmt.Fprintf(&spec, "    namespace: %s\n", ref.Namespace)
			}
		}
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDUserGroup
metadata:
  name: %s
  namespace: %s
spec:
%s`, opts.Name, opts.Namespace, spec.String())
}

// OIDCClientOptions configures a PocketIDOIDCClient YAML.
type OIDCClientOptions struct {
	InstanceSelector     map[string]string
	Name                 string
	Namespace            string
	SpecName             string // spec.name: Pocket-ID display name (defaults to metadata.name when empty)
	Notes                string
	ClientID             string // Custom client ID (defaults to Name if empty)
	CallbackURLs         []string
	LogoutCallbackURLs   []string
	BackchannelLogoutURL string // spec.backchannelLogoutUrl
	IsPublic             bool
	SkipConsent          bool
	DisableDeviceCode    bool // spec.deviceCodeEnabled: false
	RequiresPAR          bool // spec.requiresPushedAuthorizationRequests

	AccessTokenDurationMinutes  int64
	RefreshTokenDurationMinutes int64
	TokenSigningAlg             string

	FederatedIdentities    []FederatedIdentity
	AllowedUserGroups      []string // spec.allowedUserGroups[].name: PocketIDUserGroup CRs
	AllowedGroupNames      []string // spec.allowedUserGroups[].groupName: Pocket-ID groups with no CR
	AllowedGroupIDs        []string // spec.allowedUserGroups[].groupID: Pocket-ID groups with no CR
	APIAccess              []APIAccessGrant
	ClaimMappingPolicy     string // spec.claimMappingPolicyRef.name: PocketIDClaimMappingPolicy CR
	ClaimMappingPolicyName string // spec.claimMappingPolicyRef.policyName: Pocket-ID policy with no CR
	ClaimMappingPolicyID   string // spec.claimMappingPolicyRef.policyID: Pocket-ID policy with no CR
	Logo                   *OIDCLogoConfig
	Secret                 *OIDCSecretConfig
	SCIM                   *SCIMConfig
}

// FederatedIdentity configures a spec.federatedIdentities entry.
type FederatedIdentity struct {
	Issuer           string
	Subject          string
	Audience         string
	JWKS             string
	PublicKeys       []string // spec publicKeys entries, each a JSON object
	ReplayProtection bool
}

// federatedIdentitiesFromPocketID returns a client's federated identities, with no public keys
// read as nil so an identity compares equal however Pocket-ID encodes an empty list.
func federatedIdentitiesFromPocketID(clientID string) []pid.ClientFederatedIdentityDto {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()
	oidcClient, err := pid.Decode[pid.ClientWithAllowedUserGroupsDto](pocketID.GetClient(ctx, pid.ClientID(clientID)))
	Expect(err).NotTo(HaveOccurred())
	identities := oidcClient.Credentials.FederatedIdentities
	for i := range identities {
		if len(identities[i].PublicKeys) == 0 {
			identities[i].PublicKeys = nil
		}
	}
	return identities
}

// APIAccessGrant configures a spec.apiAccess entry granting permissions on a PocketIDAPI.
type APIAccessGrant struct {
	// BuiltIn grants the built-in Pocket ID API instead of APIRefName.
	BuiltIn              bool
	APIRefName           string
	APIRefNamespace      string
	DelegatedPermissions []string
	ClientPermissions    []string
	DelegatedAccess      *bool
	ClientAccess         *bool
}

// OIDCLogoConfig configures the logo spec for an OIDCClient.
type OIDCLogoConfig struct {
	AutoGenerate *bool
	NameOverride string
	LogoURL      string
	DarkLogoURL  string
}

// SCIMConfig configures the SCIM spec for an OIDCClient.
type SCIMConfig struct {
	Endpoint       string
	TokenSecretRef *SecretKeyRef
	SkipCertVerify bool
	SkipGroups     bool
	Disabled       bool
}

// SecretKeyRef references a key in a Kubernetes Secret.
type SecretKeyRef struct {
	Name string
	Key  string
}

type OIDCSecretConfig struct {
	Enabled *bool
	Name    string
	Keys    *OIDCSecretKeys
}

type OIDCSecretKeys struct {
	ClientID           string
	ClientSecret       string
	IssuerURL          string
	CallbackURLs       string
	LogoutCallbackURLs string
}

func (o OIDCClientOptions) withDefaults() OIDCClientOptions {
	if o.Name == "" {
		o.Name = "test-oidc-client"
	}
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	// A CIMD client's callback URLs come from its metadata document and are rejected in
	// the spec, so the default must not be injected for one. The https prefix is what both
	// the CRD's CEL rules and pocketid.LooksLikeCIMDID key on.
	if len(o.CallbackURLs) == 0 && !strings.HasPrefix(o.ClientID, "https://") {
		o.CallbackURLs = []string{"https://example.com/callback"}
	}
	if len(o.InstanceSelector) == 0 {
		o.InstanceSelector = sharedInstanceLabels
	}
	return o
}

func buildOIDCClientYAML(opts OIDCClientOptions) string {
	opts = opts.withDefaults()

	var spec strings.Builder
	spec.WriteString(instanceSelectorYAML(opts.InstanceSelector))

	if opts.SpecName != "" {
		fmt.Fprintf(&spec, "  name: %s\n", opts.SpecName)
	}

	if opts.ClientID != "" {
		// Quoted because a CIMD client ID is a URL.
		fmt.Fprintf(&spec, "  clientID: %q\n", opts.ClientID)
	}

	if opts.Notes != "" {
		fmt.Fprintf(&spec, "  notes: %s\n", opts.Notes)
	}

	if opts.BackchannelLogoutURL != "" {
		fmt.Fprintf(&spec, "  backchannelLogoutUrl: %q\n", opts.BackchannelLogoutURL)
	}

	if opts.IsPublic {
		spec.WriteString("  isPublic: true\n")
	}

	if opts.SkipConsent {
		spec.WriteString("  skipConsent: true\n")
	}

	if opts.DisableDeviceCode {
		spec.WriteString("  deviceCodeEnabled: false\n")
	}

	if opts.RequiresPAR {
		spec.WriteString("  requiresPushedAuthorizationRequests: true\n")
	}

	if opts.AccessTokenDurationMinutes != 0 {
		fmt.Fprintf(&spec, "  accessTokenDurationMinutes: %d\n", opts.AccessTokenDurationMinutes)
	}
	if opts.RefreshTokenDurationMinutes != 0 {
		fmt.Fprintf(&spec, "  refreshTokenDurationMinutes: %d\n", opts.RefreshTokenDurationMinutes)
	}
	if opts.TokenSigningAlg != "" {
		fmt.Fprintf(&spec, "  tokenSigningAlg: %s\n", opts.TokenSigningAlg)
	}

	writeFederatedIdentitiesYAML(&spec, opts.FederatedIdentities)

	if len(opts.CallbackURLs) > 0 {
		spec.WriteString("  callbackUrls:\n")
		for _, url := range opts.CallbackURLs {
			fmt.Fprintf(&spec, "  - %s\n", url)
		}
	}

	if len(opts.LogoutCallbackURLs) > 0 {
		spec.WriteString("  logoutCallbackUrls:\n")
		for _, url := range opts.LogoutCallbackURLs {
			fmt.Fprintf(&spec, "  - %s\n", url)
		}
	}

	if len(opts.AllowedUserGroups) > 0 || len(opts.AllowedGroupNames) > 0 || len(opts.AllowedGroupIDs) > 0 {
		spec.WriteString("  allowedUserGroups:\n")
		for _, group := range opts.AllowedUserGroups {
			fmt.Fprintf(&spec, "  - name: %s\n", group)
		}
		for _, group := range opts.AllowedGroupNames {
			fmt.Fprintf(&spec, "  - groupName: %s\n", group)
		}
		for _, group := range opts.AllowedGroupIDs {
			fmt.Fprintf(&spec, "  - groupID: %s\n", group)
		}
	}

	switch {
	case opts.ClaimMappingPolicy != "":
		fmt.Fprintf(&spec, "  claimMappingPolicyRef:\n    name: %s\n", opts.ClaimMappingPolicy)
	case opts.ClaimMappingPolicyName != "":
		fmt.Fprintf(&spec, "  claimMappingPolicyRef:\n    policyName: %q\n", opts.ClaimMappingPolicyName)
	case opts.ClaimMappingPolicyID != "":
		fmt.Fprintf(&spec, "  claimMappingPolicyRef:\n    policyID: %q\n", opts.ClaimMappingPolicyID)
	}

	writeAPIAccessYAML(&spec, opts.APIAccess)

	writeLogoYAML(&spec, opts.Logo)

	writeSecretYAML(&spec, opts.Secret)

	if opts.SCIM != nil {
		spec.WriteString("  scim:\n")
		fmt.Fprintf(&spec, "    endpoint: %s\n", opts.SCIM.Endpoint)
		if opts.SCIM.SkipCertVerify {
			spec.WriteString("    skipCertVerify: true\n")
		}
		if opts.SCIM.SkipGroups {
			spec.WriteString("    skipGroups: true\n")
		}
		if opts.SCIM.Disabled {
			spec.WriteString("    disabled: true\n")
		}
		if opts.SCIM.TokenSecretRef != nil {
			spec.WriteString("    tokenSecretRef:\n")
			fmt.Fprintf(&spec, "      name: %s\n", opts.SCIM.TokenSecretRef.Name)
			fmt.Fprintf(&spec, "      key: %s\n", opts.SCIM.TokenSecretRef.Key)
		}
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: %s
  namespace: %s
spec:
%s`, opts.Name, opts.Namespace, spec.String())
}

func writeFederatedIdentitiesYAML(spec *strings.Builder, identities []FederatedIdentity) {
	if len(identities) > 0 {
		spec.WriteString("  federatedIdentities:\n")
		for _, identity := range identities {
			fmt.Fprintf(spec, "  - issuer: %s\n", identity.Issuer)
			if identity.Subject != "" {
				fmt.Fprintf(spec, "    subject: %s\n", identity.Subject)
			}
			if identity.Audience != "" {
				fmt.Fprintf(spec, "    audience: %s\n", identity.Audience)
			}
			if identity.JWKS != "" {
				fmt.Fprintf(spec, "    jwks: %s\n", identity.JWKS)
			}
			if len(identity.PublicKeys) > 0 {
				spec.WriteString("    publicKeys:\n")
				for _, key := range identity.PublicKeys {
					fmt.Fprintf(spec, "    - %s\n", key)
				}
			}
			if identity.ReplayProtection {
				spec.WriteString("    replayProtection: true\n")
			}
		}
	}
}

func writeAPIAccessYAML(spec *strings.Builder, grants []APIAccessGrant) {
	if len(grants) > 0 {
		spec.WriteString("  apiAccess:\n")
		for _, grant := range grants {
			if grant.BuiltIn {
				spec.WriteString("  - builtIn: true\n")
			} else {
				fmt.Fprintf(spec, "  - apiRef:\n      name: %s\n", grant.APIRefName)
			}
			if grant.APIRefNamespace != "" {
				fmt.Fprintf(spec, "      namespace: %s\n", grant.APIRefNamespace)
			}
			if len(grant.DelegatedPermissions) > 0 {
				spec.WriteString("    delegatedPermissions:\n")
				for _, key := range grant.DelegatedPermissions {
					fmt.Fprintf(spec, "    - %s\n", key)
				}
			}
			if len(grant.ClientPermissions) > 0 {
				spec.WriteString("    clientPermissions:\n")
				for _, key := range grant.ClientPermissions {
					fmt.Fprintf(spec, "    - %s\n", key)
				}
			}
			if grant.DelegatedAccess != nil {
				fmt.Fprintf(spec, "    delegatedAccess: %t\n", *grant.DelegatedAccess)
			}
			if grant.ClientAccess != nil {
				fmt.Fprintf(spec, "    clientAccess: %t\n", *grant.ClientAccess)
			}
		}
	}
}

func writeLogoYAML(spec *strings.Builder, logo *OIDCLogoConfig) {
	if logo != nil {
		spec.WriteString("  logo:\n")
		if logo.AutoGenerate != nil {
			fmt.Fprintf(spec, "    autoGenerate: %t\n", *logo.AutoGenerate)
		}
		if logo.NameOverride != "" {
			fmt.Fprintf(spec, "    nameOverride: %s\n", logo.NameOverride)
		}
		if logo.LogoURL != "" {
			fmt.Fprintf(spec, "    logoUrl: %s\n", logo.LogoURL)
		}
		if logo.DarkLogoURL != "" {
			fmt.Fprintf(spec, "    darkLogoUrl: %s\n", logo.DarkLogoURL)
		}
	}
}

func writeSecretYAML(spec *strings.Builder, secret *OIDCSecretConfig) {
	if secret != nil {
		spec.WriteString("  secret:\n")
		if secret.Enabled != nil {
			fmt.Fprintf(spec, "    enabled: %t\n", *secret.Enabled)
		}
		if secret.Name != "" {
			fmt.Fprintf(spec, "    name: %s\n", secret.Name)
		}
		if secret.Keys != nil {
			spec.WriteString("    keys:\n")
			if secret.Keys.ClientID != "" {
				fmt.Fprintf(spec, "      clientID: %s\n", secret.Keys.ClientID)
			}
			if secret.Keys.ClientSecret != "" {
				fmt.Fprintf(spec, "      clientSecret: %s\n", secret.Keys.ClientSecret)
			}
			if secret.Keys.IssuerURL != "" {
				fmt.Fprintf(spec, "      issuerUrl: %s\n", secret.Keys.IssuerURL)
			}
			if secret.Keys.CallbackURLs != "" {
				fmt.Fprintf(spec, "      callbackUrls: %s\n", secret.Keys.CallbackURLs)
			}
			if secret.Keys.LogoutCallbackURLs != "" {
				fmt.Fprintf(spec, "      logoutCallbackUrls: %s\n", secret.Keys.LogoutCallbackURLs)
			}
		}
	}
}

// APIOptions configures a PocketIDAPI YAML.
type APIOptions struct {
	Name                  string // metadata.name
	Namespace             string
	SpecName              string // spec.name: Pocket-ID display name (defaults to metadata.name when empty)
	Resource              string // audience identifier (immutable); defaults from Name when empty
	Permissions           []APIPermissionOption
	InstanceSelector      map[string]string
	CIMDAccess            *bool
	AccessTokenSigningAlg string
}

// APIPermissionOption configures a spec.permissions entry.
type APIPermissionOption struct {
	Key         string
	Name        string
	Description string
	Icon        string
	CIMDAccess  bool
}

func (o APIOptions) withDefaults() APIOptions {
	if o.Name == "" {
		o.Name = "test-api"
	}
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	if o.Resource == "" {
		o.Resource = fmt.Sprintf("https://%s.example.com", o.Name)
	}
	if len(o.InstanceSelector) == 0 {
		o.InstanceSelector = sharedInstanceLabels
	}
	return o
}

func buildAPIYAML(opts APIOptions) string {
	opts = opts.withDefaults()

	var spec strings.Builder
	if opts.SpecName != "" {
		fmt.Fprintf(&spec, "  name: %s\n", opts.SpecName)
	}
	fmt.Fprintf(&spec, "  resource: %s\n", opts.Resource)

	spec.WriteString(instanceSelectorYAML(opts.InstanceSelector))

	if len(opts.Permissions) > 0 {
		spec.WriteString("  permissions:\n")
		for _, p := range opts.Permissions {
			fmt.Fprintf(&spec, "  - key: %s\n    name: %s\n", p.Key, p.Name)
			if p.Description != "" {
				fmt.Fprintf(&spec, "    description: %s\n", p.Description)
			}
			if p.Icon != "" {
				fmt.Fprintf(&spec, "    icon: %s\n", p.Icon)
			}
			if p.CIMDAccess {
				spec.WriteString("    cimdAccess: true\n")
			}
		}
	}

	if opts.CIMDAccess != nil {
		fmt.Fprintf(&spec, "  cimdAccess: %t\n", *opts.CIMDAccess)
	}
	if opts.AccessTokenSigningAlg != "" {
		fmt.Fprintf(&spec, "  accessTokenSigningAlg: %s\n", opts.AccessTokenSigningAlg)
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDAPI
metadata:
  name: %s
  namespace: %s
spec:
%s`, opts.Name, opts.Namespace, spec.String())
}

// CustomScopeOptions configures a PocketIDCustomScope YAML.
type CustomScopeOptions struct {
	Name        string
	Namespace   string
	Key         string
	Description string
	Icon        string
}

func (o CustomScopeOptions) withDefaults() CustomScopeOptions {
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	if o.Description == "" {
		o.Description = "Grants " + o.Key
	}
	return o
}

func buildCustomScopeYAML(opts CustomScopeOptions) string {
	opts = opts.withDefaults()
	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDCustomScope
metadata:
  name: %s
  namespace: %s
spec:
%s  key: %q
  description: %q
  icon: %q
`, opts.Name, opts.Namespace, instanceSelectorYAML(sharedInstanceLabels), opts.Key, opts.Description, opts.Icon)
}

// ClaimMappingPolicyOptions configures a PocketIDClaimMappingPolicy YAML.
type ClaimMappingPolicyOptions struct {
	Name           string
	Namespace      string
	IsDefault      bool
	InheritBuiltIn bool
	ClaimMappings  []ClaimMappingOption
}

// ClaimMappingOption configures a spec.claimMappings entry released in the ID token.
type ClaimMappingOption struct {
	ClaimName   string
	SourceType  string
	SourceValue string
	Scopes      []string
}

func (o ClaimMappingPolicyOptions) withDefaults() ClaimMappingPolicyOptions {
	if o.Namespace == "" {
		o.Namespace = userNS
	}
	return o
}

func buildClaimMappingPolicyYAML(opts ClaimMappingPolicyOptions) string {
	opts = opts.withDefaults()

	var spec strings.Builder
	spec.WriteString(instanceSelectorYAML(sharedInstanceLabels))
	fmt.Fprintf(&spec, "  isDefault: %t\n", opts.IsDefault)
	fmt.Fprintf(&spec, "  inheritBuiltIn: %t\n", opts.InheritBuiltIn)
	if len(opts.ClaimMappings) > 0 {
		spec.WriteString("  claimMappings:\n")
		for _, m := range opts.ClaimMappings {
			fmt.Fprintf(&spec, "  - claimName: %s\n    sourceType: %s\n    sourceValue: %q\n    scopes: [%s]\n    idToken: true\n",
				m.ClaimName, m.SourceType, m.SourceValue, `"`+strings.Join(m.Scopes, `", "`)+`"`)
		}
	}

	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: %s
  namespace: %s
spec:
%s`, opts.Name, opts.Namespace, spec.String())
}

// --- kubectl Helpers ---

// secretData returns one decoded value from a Secret, or "" when the Secret or
// the key is absent.
func secretData(secretName, namespace, key string) string {
	secret := &corev1.Secret{}
	if err := k8sClient.Get(context.Background(),
		client.ObjectKey{Name: secretName, Namespace: namespace}, secret); err != nil {
		return ""
	}
	return string(secret.Data[key])
}

// removeFinalizers clears finalizers from every operator-owned resource in the namespace,
// so teardown cannot hang on a controller that is already being torn down itself.
func removeFinalizers(namespace string) {
	for _, resource := range []string{
		"pocketiduser", "pocketidusergroup", "pocketidoidcclient", "pocketidapi",
		"pocketidcustomscope", "pocketidclaimmappingpolicy", "pocketidinstance",
	} {
		list := &unstructured.UnstructuredList{}
		gvk := resourceGVK[resource]
		gvk.Kind += "List"
		list.SetGroupVersionKind(gvk)
		if err := k8sClient.List(context.Background(), list, client.InNamespace(namespace)); err != nil {
			continue
		}
		for i := range list.Items {
			_ = patchObject(resource, list.Items[i].GetName(), namespace,
				`{"metadata":{"finalizers":null}}`)
		}
	}
}

// --- Wait Helpers ---

func waitForReady(resource, name, namespace string) {
	waitForCondition(resource, name, namespace, "Ready", "True")
}

func waitForCondition(resource, name, namespace, conditionType, status string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		obj, err := getObject(resource, name, namespace)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conditionField(obj, conditionType, "status")).To(Equal(status),
			"%s/%s should have condition %s=%s", resource, name, conditionType, status)
	}).Should(Succeed())
}

func waitForConditionReason(resource, name, namespace, conditionType, reason string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		obj, err := getObject(resource, name, namespace)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conditionField(obj, conditionType, "reason")).To(Equal(reason))
	}).Should(Succeed())
}

func waitForStatusField(resource, name, namespace, path, expected string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		obj, err := getObject(resource, name, namespace)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(fieldString(obj, path)).To(Equal(expected),
			"%s/%s field %s", resource, name, path)
	}).Should(Succeed())
}

func waitForStatusFieldNotEmpty(resource, name, namespace, path string) string {
	GinkgoHelper()
	var result string
	Eventually(func(g Gomega) {
		obj, err := getObject(resource, name, namespace)
		g.Expect(err).NotTo(HaveOccurred())
		result = fieldString(obj, path)
		g.Expect(result).NotTo(BeEmpty(), "%s/%s field %s", resource, name, path)
	}).Should(Succeed())
	return result
}

func waitForSecretKey(secretName, namespace, key string) string {
	var result string
	Eventually(func(g Gomega) {
		result = secretData(secretName, namespace, key)
		g.Expect(result).NotTo(BeEmpty())
	}).Should(Succeed())
	return result
}

// waitForReconciled waits until the resource's Ready condition is True and its
// observedGeneration has caught up to metadata.generation, i.e. the operator has fully
// reconciled the latest spec. Use this after updating a spec whose effect is not visible
// in a pollable status field, before asserting directly against Pocket-ID.
func waitForReconciled(resource, name, namespace string) { //nolint:unparam // namespace kept for parity with getObject and waitForCondition
	GinkgoHelper()
	current, err := getObject(resource, name, namespace)
	Expect(err).NotTo(HaveOccurred())
	gen := fieldString(current, ".metadata.generation")
	Expect(gen).NotTo(BeEmpty())

	Eventually(func(g Gomega) {
		obj, err := getObject(resource, name, namespace)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(conditionField(obj, "Ready", "observedGeneration")).To(Equal(gen),
			"observedGeneration should catch up to spec generation")
		g.Expect(conditionField(obj, "Ready", "status")).To(Equal("True"))
		// Ready=True is also how a resource whose deletion is blocked keeps dependents
		// resolving it, and deletion bumps the generation, so the reason is what separates
		// "this generation reached Pocket-ID" from "this generation is stuck mid-delete".
		g.Expect(conditionField(obj, "Ready", "reason")).To(Equal("Reconciled"))
	}).Should(Succeed())
}

func waitForResourceDeleted(resource, name, namespace string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		_, err := getObject(resource, name, namespace)
		g.Expect(isGone(err)).To(BeTrue(), "%s/%s should be gone, got %v", resource, name, err)
	}).Should(Succeed())
}

// isGone reports whether a Get proves the object is absent. A missing object is the usual
// case; a missing *kind* also counts, because the httproute specs uninstall the Gateway API
// CRD at runtime and nothing of that kind can exist once its definition is gone.
func isGone(err error) bool {
	return apierrors.IsNotFound(err) || meta.IsNoMatchError(err) ||
		runtime.IsNotRegisteredError(err)
}

func waitForSecretExists(secretName, namespace string) { //nolint:unparam // namespace kept for parity with getObject and waitForCondition
	GinkgoHelper()
	Eventually(func(g Gomega) {
		_, err := getObject("secret", secretName, namespace)
		g.Expect(err).NotTo(HaveOccurred(), "secret %s should exist", secretName)
	}).Should(Succeed())
}

func waitForSecretNotExists(secretName, namespace string) {
	GinkgoHelper()
	Eventually(func(g Gomega) {
		_, err := getObject("secret", secretName, namespace)
		g.Expect(isGone(err)).To(BeTrue(), "secret %s should be gone, got %v", secretName, err)
	}).Should(Succeed())
}

// --- Create and Wait Helpers ---

func createInstance(opts InstanceOptions) {
	applyYAML(buildInstanceYAML(opts))
}

func createInstanceAndWaitReady(opts InstanceOptions) {
	opts = opts.withDefaults()
	createInstance(opts)
	Eventually(func(g Gomega) {
		output := getField("pocketidinstance", opts.Name, opts.Namespace, ".status.conditions[?(@.type=='Ready')].status")
		g.Expect(output).To(Equal("True"))
	}).Should(Succeed())
}

func createUser(opts UserOptions) {
	applyYAML(buildUserYAML(opts))
}

func createUserAndWaitReady(opts UserOptions) {
	opts = opts.withDefaults()
	createUser(opts)
	waitForReady("pocketiduser", opts.Name, opts.Namespace)
}

// allowAllUsers opens a client, which nobody can sign in to without groups.
func allowAllUsers(clientName string) {
	GinkgoHelper()
	Expect(patchObject("pocketidoidcclient", clientName, userNS,
		`{"spec":{"allowedUserGroups":[{"all":true}]}}`)).To(Succeed())
	waitForReconciled("pocketidoidcclient", clientName, userNS)
}

func createUserGroup(opts UserGroupOptions) {
	applyYAML(buildUserGroupYAML(opts))
}

func createUserGroupAndWaitReady(opts UserGroupOptions) {
	opts = opts.withDefaults()
	createUserGroup(opts)
	waitForReady("pocketidusergroup", opts.Name, opts.Namespace)
}

func createAPI(opts APIOptions) {
	applyYAML(buildAPIYAML(opts))
}

func createAPIAndWaitReady(opts APIOptions) {
	opts = opts.withDefaults()
	createAPI(opts)
	waitForReady("pocketidapi", opts.Name, opts.Namespace)
}

func createCustomScopeAndWaitReady(opts CustomScopeOptions) {
	opts = opts.withDefaults()
	applyYAML(buildCustomScopeYAML(opts))
	waitForReady("pocketidcustomscope", opts.Name, opts.Namespace)
}

func createClaimMappingPolicy(opts ClaimMappingPolicyOptions) {
	applyYAML(buildClaimMappingPolicyYAML(opts))
}

func createClaimMappingPolicyAndWaitReady(opts ClaimMappingPolicyOptions) {
	opts = opts.withDefaults()
	createClaimMappingPolicy(opts)
	waitForReady("pocketidclaimmappingpolicy", opts.Name, opts.Namespace)
}

func createOIDCClient(opts OIDCClientOptions) {
	applyYAML(buildOIDCClientYAML(opts))
}

func createOIDCClientAndWaitReady(opts OIDCClientOptions) {
	opts = opts.withDefaults()
	createOIDCClient(opts)
	waitForReady("pocketidoidcclient", opts.Name, opts.Namespace)
}

// --- Misc Helpers ---

func createSecretYAML(name, namespace string, data map[string]string) string {
	var dataLines strings.Builder
	for k, v := range data {
		fmt.Fprintf(&dataLines, "  %s: %s\n", k, v)
	}

	return fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: %s
type: Opaque
stringData:
%s`, name, namespace, dataLines.String())
}

// applyTLSSecret creates a kubernetes.io/tls Secret holding a self-signed certificate
// for dnsName, which is deliberately not the Service DNS name the operator dials: the
// operator must reach the instance without being able to verify the peer.
func applyTLSSecret(name, namespace, dnsName string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).NotTo(HaveOccurred())

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	Expect(err).NotTo(HaveOccurred())

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	applyYAML(fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: %s
  namespace: %s
type: kubernetes.io/tls
data:
  tls.crt: %s
  tls.key: %s
`, name, namespace,
		base64.StdEncoding.EncodeToString(certPEM),
		base64.StdEncoding.EncodeToString(keyPEM)))
}

// podLogs returns a pod's logs. Logs are a subresource the typed client cannot read,
// so this is the one place the suite still needs a clientset.
func podLogs(name, namespace string) string {
	stream, err := clientSet.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{}).
		Stream(context.Background())
	if err != nil {
		return ""
	}
	defer func() { _ = stream.Close() }()

	out, err := io.ReadAll(stream)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// addUserToGroupInPocketID adds a user to a group directly via the Pocket-ID API,
// bypassing the operator. This simulates a user being added through the UI. The API
// replaces the whole membership list, so the current members are read first and the new
// user appended.
func addUserToGroupInPocketID(groupID, userID string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	Expect(pid.Check(pocketID.UpdateUsersInGroup(ctx, groupID, nil, pid.UserGroupUpdateUsersDto{
		UserIDs: append(groupMemberIDs(groupID), userID),
	}))).To(Succeed(), "adding user %s to group %s", userID, groupID)
}

// createAPIInPocketID creates an API directly via the Pocket-ID API (bypassing the
// operator, simulating creation through the UI) and returns the new API's ID. Used to
// test adoption of a pre-existing API by resource.
func createAPIInPocketID(name, resource string) string {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	api, err := pid.Decode[pid.APIResponseDto](pocketID.CreateAPI(ctx, pid.APICreateDto{Name: name, Resource: resource}))
	Expect(err).NotTo(HaveOccurred(), "creating API %q", name)
	Expect(api.ID).NotTo(BeEmpty())
	return api.ID
}

// createCustomScopeInPocketID creates a custom scope directly via the Pocket-ID API,
// simulating one made in the UI, and returns the new scope's ID.
func createCustomScopeInPocketID(key, description string) string {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	scope, err := pid.Decode[pid.CustomScopeDto](pocketID.CreateCustomScope(ctx, pid.CustomScopeInputDto{Key: key, Name: key, Description: description}))
	Expect(err).NotTo(HaveOccurred(), "creating custom scope %q", key)
	return scope.ID
}

// createClaimMappingPolicyInPocketID creates a policy directly via the Pocket-ID API,
// simulating one made in the UI, that releases a static claim with scope. It returns the
// new policy's ID.
func createClaimMappingPolicyInPocketID(name, scope string) string {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	policy, err := pid.Decode[pid.ClaimMappingPolicyDto](pocketID.CreateClaimMappingPolicy(ctx, pid.ClaimMappingPolicyInputDto{
		Name: name,
		ClaimMappings: nullable.NewNullableWithValue([]pid.ClaimMappingInputDto{{
			ClaimName:   "ui_claim",
			SourceType:  pid.ClaimMappingInputDtoSourceTypeStatic,
			SourceValue: "ui",
			Scope:       &[]string{scope},
			IDToken:     new(true),
		}}),
	}))
	Expect(err).NotTo(HaveOccurred(), "creating claim mapping policy %q", name)
	return policy.ID
}

// grantAPIAccessInPocketID grants a client delegated access to an API directly via the
// Pocket-ID API, simulating access granted in the UI.
func grantAPIAccessInPocketID(apiID, clientID string, permissionIDs ...string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	Expect(pid.Check(pocketID.UpdateClientAccessToAPI(ctx, apiID, pid.ClientID(clientID), pid.APIClientGrantUpdateDto{
		ClientAccess:               new(false),
		ClientPermissionIDs:        nullable.NewNullableWithValue([]string{}),
		UserDelegatedAccess:        new(true),
		UserDelegatedPermissionIDs: nullable.NewNullableWithValue(append([]string{}, permissionIDs...)),
	}))).To(Succeed(), "granting client %s access to API %s", clientID, apiID)
}

// deleteUserGroupInPocketID deletes a user group directly via the Pocket-ID API,
// simulating a group removed out-of-band (another cluster, or the UI).
func deleteUserGroupInPocketID(groupID string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	Expect(pid.Check(pocketID.DeleteUserGroup(ctx, groupID))).To(Succeed(), "deleting group %s", groupID)
}

func clientSecretsSectionFromPocketID(clientID string) string {
	body := getFromPocketID("/api/admin/clients/" + clientID)
	section := regexp.MustCompile(`"secrets":\[[^\]]*\]`).FindString(body)
	Expect(section).NotTo(BeEmpty(),
		"a client read must carry credentials.secrets; the operator has no other source for them: %s", body)
	return section
}

// clientSecretIDsFromPocketID returns the IDs of the secrets Pocket-ID holds for a client, in the
// order the API reports them.
func clientSecretIDsFromPocketID(clientID string) []string {
	return matchAllInClientSecrets(clientSecretsSectionFromPocketID(clientID), "id")
}

// clientSecretPrefixesFromPocketID returns the clear-text prefixes Pocket-ID recorded for a
// client's secrets. The operator identifies its own credential by matching these, so how much of
// the value they carry is a contract with Pocket-ID rather than an implementation detail.
func clientSecretPrefixesFromPocketID(clientID string) []string {
	return matchAllInClientSecrets(clientSecretsSectionFromPocketID(clientID), "prefix")
}

func matchAllInClientSecrets(section, field string) []string {
	var values []string
	for _, match := range regexp.MustCompile(`"`+field+`":"([^"]*)"`).FindAllStringSubmatch(section, -1) {
		values = append(values, match[1])
	}
	return values
}

// deleteClientSecretInPocketID retires a client secret directly via the Pocket-ID API,
// simulating one revoked through the UI or by another cluster.
func deleteClientSecretInPocketID(clientID, secretID string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	Expect(pid.Check(pocketID.DeleteClientSecret(ctx, pid.ClientID(clientID), secretID))).
		To(Succeed(), "deleting secret %s of client %s", secretID, clientID)
}

func getGroupMembersFromPocketID(groupID string) string {
	GinkgoHelper()
	return strings.Join(groupMemberIDs(groupID), " ")
}

// groupMemberIDs returns the IDs of a group's members, sorted.
func groupMemberIDs(groupID string) []string {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	group, err := pid.Decode[pid.UserGroupDto](pocketID.GetUserGroupByID(ctx, groupID, nil))
	Expect(err).NotTo(HaveOccurred(), "reading group %s", groupID)
	ids := make([]string, 0, len(group.Users))
	for _, user := range group.Users {
		ids = append(ids, user.ID)
	}
	slices.Sort(ids)
	return ids
}

// instanceSelectorYAML renders a spec.instanceSelector block, or nothing when no labels
// are given.
func instanceSelectorYAML(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
	}
	var out strings.Builder
	out.WriteString("  instanceSelector:\n    matchLabels:\n")
	for k, v := range labels {
		fmt.Fprintf(&out, "      %s: %s\n", k, v)
	}
	return out.String()
}
