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
	"strings"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// SensitiveValue holds a value that can be provided as plain text or from a Kubernetes secret/configmap.
// +kubebuilder:validation:XValidation:rule="!(has(self.value) && has(self.valueFrom))",message="set at most one of value or valueFrom"
type SensitiveValue struct {
	// Plain text value.
	// +optional
	Value string `json:"value,omitempty"`

	// Source for the value (e.g. secretKeyRef, configMapKeyRef).
	// +optional
	ValueFrom *corev1.EnvVarSource `json:"valueFrom,omitempty"`
}

// ExternalInstanceConfig points the operator at an existing, externally-managed Pocket-ID instead of deploying one. When set, the operator creates no workload and manages OIDC clients, users, and groups on that instance via its API.
// +kubebuilder:validation:XValidation:rule="has(self.apiKeySecretRef) != has(self.clientCredentials)",message="set exactly one of apiKeySecretRef or clientCredentials"
type ExternalInstanceConfig struct {
	// URL is the base URL of the existing Pocket-ID instance (e.g. https://auth.example.com).
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^https?://`
	URL string `json:"url"`

	// APIURL is the base URL the operator calls for the Pocket-ID API, e.g. an in-cluster Service (http://pocket-id.pocket-id.svc:1411). Defaults to url. Issuer, endpoint, and login URLs the operator publishes always use url. TLS is verified against the operator's system trust store.
	// +optional
	// +kubebuilder:validation:Pattern=`^https?://`
	APIURL string `json:"apiUrl,omitempty"`

	// APIKeySecretRef references a Secret key holding a Pocket-ID API key with permission to manage clients, users, and groups on the instance.
	// +optional
	APIKeySecretRef *corev1.SecretKeySelector `json:"apiKeySecretRef,omitempty"`

	// ClientCredentials authenticates as an OIDC client granted access to the built-in Pocket ID API, instead of with an API key.
	// +optional
	ClientCredentials *ExternalClientCredentials `json:"clientCredentials,omitempty"`
}

// ExternalClientCredentials authenticates the operator as an OIDC client with the client credentials grant.
type ExternalClientCredentials struct {
	// ClientID is the ID of a confidential OIDC client granted client permissions on the built-in Pocket ID API. Can be a plain value or reference a secret.
	// +kubebuilder:validation:Required
	ClientID StringValue `json:"clientID"`

	// ClientSecretRef references a Secret key holding the client's secret.
	// +kubebuilder:validation:Required
	ClientSecretRef corev1.SecretKeySelector `json:"clientSecretRef"`
}

// EffectiveAppURL returns the externally-reachable URL of the Pocket-ID instance. This can be the external URL for adopted instances, otherwise the deployed instance's appUrl.
func (i *PocketIDInstance) EffectiveAppURL() string {
	if i.Spec.External != nil && i.Spec.External.URL != "" {
		return strings.TrimRight(i.Spec.External.URL, "/")
	}
	return strings.TrimRight(i.Spec.AppURL, "/")
}

// S3Config configures S3 as the file backend. When present, the operator sets FILE_BACKEND=s3.
type S3Config struct {
	// S3 bucket name.
	// Sets S3_BUCKET. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Bucket string `json:"bucket"`

	// S3 region.
	// Sets S3_REGION. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Region string `json:"region"`

	// S3 endpoint URL.
	// Sets S3_ENDPOINT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// S3 access key ID.
	// Sets S3_ACCESS_KEY_ID. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	AccessKeyID SensitiveValue `json:"accessKeyId"`

	// S3 secret access key.
	// Sets S3_SECRET_ACCESS_KEY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	SecretAccessKey SensitiveValue `json:"secretAccessKey"`

	// Use path-style S3 URLs.
	// Sets S3_FORCE_PATH_STYLE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	ForcePathStyle *bool `json:"forcePathStyle,omitempty"`

	// Disable default S3 integrity checks.
	// Sets S3_DISABLE_DEFAULT_INTEGRITY_CHECKS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	DisableDefaultIntegrityChecks *bool `json:"disableDefaultIntegrityChecks,omitempty"`
}

// FrancisConfig connects Pocket-ID to a standalone Francis actor runtime. Set at most one of hostPSK or hostJWTFile.
type FrancisConfig struct {
	// Addresses (host:port) of the runtime.
	// Sets FRANCIS_RUNTIME_ADDRESS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Addresses []string `json:"addresses"`

	// Pre-shared key matching the runtime's bootstrap.hostPSK.
	// Sets FRANCIS_HOST_PSK. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	HostPSK *SensitiveValue `json:"hostPSK,omitempty"`

	// Path of a token file the runtime accepts, e.g. a projected service account token mounted through podTemplate and persistence.extraVolumeMounts.
	// Sets FRANCIS_HOST_JWT_FILE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	HostJWTFile string `json:"hostJWTFile,omitempty"`

	// PEM-encoded cluster CA of the runtime. When unset, Pocket-ID trusts the certificate it sees on the first connection.
	// Sets FRANCIS_CA. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	CA *SensitiveValue `json:"ca,omitempty"`
}

// SMTPConfig configures SMTP email transport.
type SMTPConfig struct {
	// SMTP server hostname.
	// Sets SMTP_HOST. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Host string `json:"host"`

	// SMTP server port.
	// Sets SMTP_PORT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Port int32 `json:"port"`

	// Sender email address.
	// Sets SMTP_FROM. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	From string `json:"from"`

	// SMTP username.
	// Sets SMTP_USER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	User string `json:"user,omitempty"`

	// SMTP password.
	// Sets SMTP_PASSWORD. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Password *SensitiveValue `json:"password,omitempty"`

	// SMTP TLS mode.
	// Sets SMTP_TLS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	TLS string `json:"tls,omitempty"`

	// Skip SMTP certificate verification.
	// Sets SMTP_SKIP_CERT_VERIFY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SkipCertVerify *bool `json:"skipCertVerify,omitempty"`
}

// EmailNotificationsConfig controls which email notifications Pocket-ID sends. Requires smtp.
type EmailNotificationsConfig struct {
	// Whether users can request a login code by email.
	// Sets EMAIL_LOGIN_CODES. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Enum=disabled;enabled;optIn
	// +optional
	LoginCodes string `json:"loginCodes,omitempty"`

	// Whether admins can request a login code by email.
	// Sets EMAIL_LOGIN_CODES_FOR_ADMINS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	LoginCodesForAdmins *bool `json:"loginCodesForAdmins,omitempty"`

	// Email verification mode.
	// With required, non-admin users (including operator-managed ones) must verify their email before using Pocket-ID.
	// Sets EMAIL_VERIFICATION. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Enum=disabled;optional;required
	// +optional
	VerificationMode string `json:"verificationMode,omitempty"`
}

// LDAPAttributeMappingConfig maps LDAP attributes to Pocket-ID user/group fields.
type LDAPAttributeMappingConfig struct {
	// User unique identifier attribute.
	// Sets LDAP_ATTRIBUTE_USER_UNIQUE_IDENTIFIER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserUniqueIdentifier string `json:"userUniqueIdentifier,omitempty"`

	// Username attribute.
	// Sets LDAP_ATTRIBUTE_USER_USERNAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserUsername string `json:"userUsername,omitempty"`

	// Email attribute.
	// Sets LDAP_ATTRIBUTE_USER_EMAIL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserEmail string `json:"userEmail,omitempty"`

	// First name attribute.
	// Sets LDAP_ATTRIBUTE_USER_FIRST_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserFirstName string `json:"userFirstName,omitempty"`

	// Last name attribute.
	// Sets LDAP_ATTRIBUTE_USER_LAST_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserLastName string `json:"userLastName,omitempty"`

	// Display name attribute.
	// Sets LDAP_ATTRIBUTE_USER_DISPLAY_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserDisplayName string `json:"userDisplayName,omitempty"`

	// Profile picture attribute.
	// Sets LDAP_ATTRIBUTE_USER_PROFILE_PICTURE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserProfilePicture string `json:"userProfilePicture,omitempty"`

	// Language attribute.
	// Sets LDAP_ATTRIBUTE_USER_LANGUAGE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserLanguage string `json:"userLanguage,omitempty"`

	// Group membership attribute.
	// Sets LDAP_ATTRIBUTE_GROUP_MEMBER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	GroupMember string `json:"groupMember,omitempty"`

	// Group unique identifier attribute.
	// Sets LDAP_ATTRIBUTE_GROUP_UNIQUE_IDENTIFIER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	GroupUniqueIdentifier string `json:"groupUniqueIdentifier,omitempty"`

	// Group name attribute.
	// Sets LDAP_ATTRIBUTE_GROUP_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	GroupName string `json:"groupName,omitempty"`
}

// LDAPConfig configures LDAP authentication. When present, the operator sets LDAP_ENABLED=true.
type LDAPConfig struct {
	// LDAP server URL.
	// Sets LDAP_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	URL string `json:"url"`

	// Bind DN.
	// Sets LDAP_BIND_DN. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	BindDN string `json:"bindDN"`

	// Bind password.
	// Sets LDAP_BIND_PASSWORD. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	BindPassword SensitiveValue `json:"bindPassword"`

	// Search base DN.
	// Sets LDAP_BASE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	Base string `json:"base"`

	// Skip LDAP certificate verification.
	// Sets LDAP_SKIP_CERT_VERIFY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SkipCertVerify *bool `json:"skipCertVerify,omitempty"`

	// Disable removed users instead of deleting them.
	// Sets LDAP_SOFT_DELETE_USERS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SoftDeleteUsers *bool `json:"softDeleteUsers,omitempty"`

	// Let LDAP users override their profile picture.
	// Sets LDAP_ALLOW_PROFILE_PICTURE_OVERRIDE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowProfilePictureOverride *bool `json:"allowProfilePictureOverride,omitempty"`

	// Group that grants admin privileges.
	// Sets LDAP_ADMIN_GROUP_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AdminGroupName string `json:"adminGroupName,omitempty"`

	// User search filter.
	// Sets LDAP_USER_SEARCH_FILTER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserSearchFilter string `json:"userSearchFilter,omitempty"`

	// Group search filter.
	// Sets LDAP_USER_GROUP_SEARCH_FILTER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserGroupSearchFilter string `json:"userGroupSearchFilter,omitempty"`

	// LDAP attribute mappings.
	// +optional
	AttributeMapping *LDAPAttributeMappingConfig `json:"attributeMapping,omitempty"`
}

// LoggingConfig configures logging behavior.
type LoggingConfig struct {
	// Log level.
	// Sets LOG_LEVEL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Level string `json:"level,omitempty"`

	// JSON log output.
	// Sets LOG_JSON. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	JSON *bool `json:"json,omitempty"`

	// Include SQL query arguments in debug logs and traces.
	// Sets LOG_QUERY_ARGS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	QueryArgs *bool `json:"queryArgs,omitempty"`
}

// TracingConfig enables OpenTelemetry tracing. When present, the operator sets OTEL_TRACES_EXPORTER=otlp.
// Configure other OTEL_* variables via spec.env.
type TracingConfig struct {
	// OTLP traces endpoint, including the path.
	// Sets OTEL_EXPORTER_OTLP_TRACES_ENDPOINT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
}

// UIImage sets one application image.
// +kubebuilder:validation:XValidation:rule="has(self.url) != has(self.filePath)",message="set exactly one of url or filePath"
type UIImage struct {
	// HTTP(S) URL downloaded by Pocket ID. The URL is sent to Pocket ID only when it's changed.
	// +kubebuilder:validation:Pattern=`^https?://[^/\s?#]+`
	// +optional
	URL string `json:"url,omitempty"`

	// Absolute path inside the Pocket ID container. Locks the image in the UI.
	// Sets the image's environment variable, such as LOGO_LIGHT_PATH for logoLight.
	// +kubebuilder:validation:Pattern=`^/.`
	// +optional
	FilePath string `json:"filePath,omitempty"`
}

// UIFont sets the title font, overriding appearance.font.
type UIFont struct {
	// Absolute path to the title font inside the Pocket ID container.
	// Sets the FONT_PATH environment variable.
	// +kubebuilder:validation:Pattern=`^/.`
	FilePath string `json:"filePath"`
}

// UIAssets configures application branding.
type UIAssets struct {
	// +optional
	LogoLight *UIImage `json:"logoLight,omitempty"`
	// +optional
	LogoDark *UIImage `json:"logoDark,omitempty"`
	// +optional
	EmailLogo *UIImage `json:"emailLogo,omitempty"`
	// +optional
	Favicon *UIImage `json:"favicon,omitempty"`
	// PNG icon for home screens and link previews (Pocket ID 3.6+).
	// +optional
	SquareLogo *UIImage `json:"squareLogo,omitempty"`
	// +optional
	BackgroundImage *UIImage `json:"backgroundImage,omitempty"`
	// +optional
	DefaultProfilePicture *UIImage `json:"defaultProfilePicture,omitempty"`
	// +optional
	Font *UIFont `json:"font,omitempty"`
}

// UIConfig configures Pocket-ID UI settings.
type UIConfig struct {
	// Branding assets (Pocket ID 3.1+). External instances support only URLs.
	// Managed instances with uiConfigDisabled support only file paths.
	// +optional
	Assets *UIAssets `json:"assets,omitempty"`

	// UI appearance settings, as a YAML object.
	// Sets APPEARANCE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Type=object
	// +optional
	Appearance *apiextensionsv1.JSON `json:"appearance,omitempty"`

	// Application name.
	// Sets APP_NAME. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AppName string `json:"appName,omitempty"`

	// Session duration in minutes.
	// Sets SESSION_DURATION. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SessionDuration *int32 `json:"sessionDuration,omitempty"`

	// Post-login redirect page.
	// Sets HOME_PAGE_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	HomePageURL string `json:"homePageUrl,omitempty"`

	// Icon collection the admin UI's logo picker offers, or disabled.
	// Not used for the logos the operator generates for OIDC clients (see PocketIDOIDCClient spec.logo).
	// Sets ICON_LIBRARY_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	IconLibraryURL string `json:"iconLibraryUrl,omitempty"`
}

// UserManagementConfig configures user registration and account settings.
type UserManagementConfig struct {
	// Mark emails as verified.
	// Sets EMAILS_VERIFIED. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	EmailsVerified *bool `json:"emailsVerified,omitempty"`

	// Allow users to edit their own account.
	// Sets ALLOW_OWN_ACCOUNT_EDIT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowOwnAccountEdit *bool `json:"allowOwnAccountEdit,omitempty"`

	// Require an email address.
	// Sets REQUIRE_USER_EMAIL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	RequireUserEmail *bool `json:"requireUserEmail,omitempty"`

	// User signup mode.
	// Sets ALLOW_USER_SIGNUPS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowUserSignups string `json:"allowUserSignups,omitempty"`

	// Default custom claims for new users.
	// JSON-encoded into SIGNUP_DEFAULT_CUSTOM_CLAIMS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SignupDefaultCustomClaims []CustomClaim `json:"signupDefaultCustomClaims,omitempty"`

	// Default user group IDs for new users.
	// JSON-encoded into SIGNUP_DEFAULT_USER_GROUP_IDS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SignupDefaultUserGroupIDs []string `json:"signupDefaultUserGroupIds,omitempty"`
}

// WebAuthnConfig restricts which passkeys Pocket-ID accepts.
type WebAuthnConfig struct {
	// Passkey user verification requirement.
	// Sets WEBAUTHN_USER_VERIFICATION. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UserVerification string `json:"userVerification,omitempty"`

	// Allow synced passkeys.
	// Sets WEBAUTHN_ALLOW_SYNCED_PASSKEYS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowSyncedPasskeys *bool `json:"allowSyncedPasskeys,omitempty"`

	// Accepted authenticator type.
	// Sets WEBAUTHN_AUTHENTICATOR_ATTACHMENT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AuthenticatorAttachment string `json:"authenticatorAttachment,omitempty"`

	// Passkey attestation requirement.
	// Sets WEBAUTHN_ATTESTATION. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Attestation string `json:"attestation,omitempty"`

	// FIDO metadata source for passkey attestation, or disabled.
	// Sets FIDO_MDS_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	FidoMDSURL string `json:"fidoMdsUrl,omitempty"`

	// FIDO metadata source for passkey names and icons, or disabled.
	// Sets FIDO_CMDS_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	FidoCMDSURL string `json:"fidoCmdsUrl,omitempty"`

	// Origins that may embed Pocket-ID in an iframe and sign in with a passkey there.
	// Sets ALLOWED_FRAME_ANCESTORS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowedFrameAncestors []string `json:"allowedFrameAncestors,omitempty"`
}

// BuiltInAPIConfig configures the built-in Pocket ID API.
type BuiltInAPIConfig struct {
	// CIMDPermissions are the permission keys every client registered through a Client ID Metadata Document may request on behalf of a user, e.g. "users:read". An empty list turns CIMD access off.
	// +optional
	CIMDPermissions []string `json:"cimdPermissions,omitempty"`
}

// GeoIPConfig configures GeoIP/MaxMind integration for audit log geolocation.
type GeoIPConfig struct {
	// MaxMind license key.
	// Sets MAXMIND_LICENSE_KEY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	MaxmindLicenseKey *SensitiveValue `json:"maxmindLicenseKey,omitempty"`

	// GeoLite2 database path.
	// Sets GEOLITE_DB_PATH. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	DBPath string `json:"dbPath,omitempty"`

	// GeoLite2 database download URL.
	// Sets GEOLITE_DB_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	DBURL *SensitiveValue `json:"dbUrl,omitempty"`

	// Use Cloudflare's location headers instead of a GeoLite database.
	// Sets CLOUDFLARE_LOCATION_HEADERS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	CloudflareLocationHeaders *bool `json:"cloudflareLocationHeaders,omitempty"`
}

// AuditLogStreamConfig forwards the audit log to an HTTP collector such as a SIEM.
type AuditLogStreamConfig struct {
	// Collector endpoint the audit events are sent to.
	// Sets AUDIT_LOG_STREAM_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Required
	URL SensitiveValue `json:"url"`

	// Credential sent to the collector.
	// Sets AUDIT_LOG_STREAM_KEY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Key *SensitiveValue `json:"key,omitempty"`

	// Name of the header the key is sent in.
	// Sets AUDIT_LOG_STREAM_AUTH_HEADER. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AuthHeader string `json:"authHeader,omitempty"`

	// Wire format of the batches.
	// Sets AUDIT_LOG_STREAM_FORMAT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	Format string `json:"format,omitempty"`
}

// PersistenceConfig configures persistence for the pocket-id container.
type PersistenceConfig struct {
	PVCConfig `json:",inline"`

	// Path where the data volume is mounted in the container.
	// +kubebuilder:default="/app/data"
	// +optional
	Path string `json:"path,omitempty"`

	// Extra volume mounts to add to the pocket-id container. This is useful for mounting volumes defined in spec.podTemplate.
	// +optional
	ExtraVolumeMounts []corev1.VolumeMount `json:"extraVolumeMounts,omitempty"`

	// Configures persistence for the cache folder, which holds files Pocket-ID can download or render again.
	// If not enabled, an emptyDir is mounted instead.
	// +optional
	Cache *CacheConfig `json:"cache,omitempty"`
}

// CacheConfig configures the cache folder of the pocket-id container.
type CacheConfig struct {
	PVCConfig `json:",inline"`

	// Path where the cache volume is mounted in the container, /app/cache if unset.
	// Sets CACHE_PATH. See https://pocket-id.org/docs/configuration/environment-variables.
	// +kubebuilder:validation:Pattern=`^/`
	// +optional
	Path string `json:"path,omitempty"`
}

// PVCConfig configures a volume backed by a PersistentVolumeClaim.
type PVCConfig struct {
	// Enables mounting a persistent volume.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// Name of an existing, externally-managed PVC to mount.
	// +optional
	ExistingClaim string `json:"existingClaim,omitempty"`

	// Name of the StorageClass to provision a volume from.
	// +optional
	StorageClass string `json:"storageClass,omitempty"`

	// Size of the claim to dynamically provision.
	// +kubebuilder:default="1Gi"
	// +optional
	Size resource.Quantity `json:"size,omitempty"`

	// AccessModes for the PVC.
	// +kubebuilder:default={"ReadWriteOnce"}
	// +optional
	AccessModes []corev1.PersistentVolumeAccessMode `json:"accessModes,omitempty"`

	// SubPath within the volume to mount (volumeMount.subPath).
	// +optional
	SubPath string `json:"subPath,omitempty"`
}

// HTTPRouteConfig configures an HTTPRoute (Gateway API) for the instance. Gateway API CRDs must already be present in the cluster.
type HTTPRouteConfig struct {
	// Enables creation of an HTTPRoute.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// Name override for the HTTPRoute (defaults to the instance name).
	// +optional
	Name string `json:"name,omitempty"`

	// Additional labels for the HTTPRoute.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Additional annotations for the HTTPRoute.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Gateway parent references.
	// +kubebuilder:validation:MinItems=1
	ParentRefs []gatewayv1.ParentReference `json:"parentRefs"`

	// Hostnames for the route.
	// Automatically set to the hostnames from spec.appUrl and spec.previousAppUrl if not specified.
	// +optional
	Hostnames []gatewayv1.Hostname `json:"hostnames,omitempty"`

	// Template is merged with the operator-built HTTPRoute spec.
	// Operator-managed fields (parentRefs, hostnames, and the default backend rule to the Service) always take precedence.
	// +optional
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	Template *gatewayv1.HTTPRouteSpec `json:"template,omitempty"`
}

// TrustedProxiesConfig configures which upstream proxies Pocket-ID trusts for X-Forwarded-* headers (the TRUST_PROXY environment variable).
// This determines the client IP Pocket-ID sees, which feeds rate limiting, audit-log IPs, and GeoIP.
// When this section is omitted, the operator sets TRUST_PROXY=false unless it manages the instance's route (spec.route.enabled), in which case it trusts the private/loopback ranges where a Gateway's IP would be.
type TrustedProxiesConfig struct {
	// Enabled turns on trust of X-Forwarded-* headers. When false, TRUST_PROXY is set to "false".
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// CIDRs is the list of trusted proxy IPs/CIDRs. Only used when enabled is true. When empty, TRUST_PROXY is set to "true", trusting all upstream sources.
	// To restrict trust, list explicit ranges, e.g. the cluster pod network or a CDN's published ranges when it connects directly to the pod.
	// +optional
	CIDRs []string `json:"cidrs,omitempty"`
}

// OutboundAllowedHostsConfig lists the private or reserved destinations Pocket-ID may reach when fetching URLs for each feature.
// Entries are IP addresses, CIDR ranges, hostnames ("*.example.com" matches subdomains) or the keywords "private", "loopback" and "none".
// An unset field keeps Pocket-ID's default; use ["none"] to block every private destination.
type OutboundAllowedHostsConfig struct {
	// Application image downloads from ui.assets URLs.
	// Sets OUTBOUND_ALLOWED_HOSTS_APPLICATION_IMAGE.
	// +optional
	ApplicationImage []string `json:"applicationImage,omitempty"`

	// Client logo downloads. The icon library host is always allowed.
	// Sets OUTBOUND_ALLOWED_HOSTS_CLIENT_LOGO. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	ClientLogo []string `json:"clientLogo,omitempty"`

	// OAuth Client ID Metadata Document fetches.
	// Sets OUTBOUND_ALLOWED_HOSTS_CLIENT_METADATA. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	ClientMetadata []string `json:"clientMetadata,omitempty"`

	// SCIM provisioning requests. Pocket-ID defaults to private,loopback.
	// Sets OUTBOUND_ALLOWED_HOSTS_SCIM. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	SCIM []string `json:"scim,omitempty"`

	// Back-channel logout requests. Pocket-ID defaults to private,loopback.
	// Sets OUTBOUND_ALLOWED_HOSTS_BACKCHANNEL_LOGOUT. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	BackchannelLogout []string `json:"backchannelLogout,omitempty"`

	// Federated identity JWKS fetches. Pocket-ID defaults to private,loopback.
	// Sets OUTBOUND_ALLOWED_HOSTS_FEDERATED_JWKS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	FederatedJWKS []string `json:"federatedJwks,omitempty"`

	// LDAP profile picture downloads.
	// Sets OUTBOUND_ALLOWED_HOSTS_LDAP_PICTURE. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	LDAPPicture []string `json:"ldapPicture,omitempty"`
}

// PodDisruptionBudgetConfig configures the instance's PodDisruptionBudget.
type PodDisruptionBudgetConfig struct {
	// Creates a PodDisruptionBudget above 1 replica, so a node drain stops one pod at a time.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`
}

// MetricsConfig configures the Prometheus metrics endpoint for Pocket-ID.
type MetricsConfig struct {
	// Enables the Prometheus metrics endpoint.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled"`

	// Port for the Prometheus metrics endpoint.
	// +kubebuilder:default=9464
	// +optional
	Port int32 `json:"port,omitempty"`
}

// TLSConfig terminates TLS inside the Pocket-ID pod instead of at a proxy in front of it. Pocket-ID watches the mount, so certificate renewals can be picked up without restarting the pod.
// +kubebuilder:validation:XValidation:rule="size(self.secretRef.name) > 0",message="tls.secretRef.name is required"
type TLSConfig struct {
	// SecretRef names a kubernetes.io/tls Secret in the instance's namespace holding tls.crt and tls.key.
	// +kubebuilder:validation:Required
	SecretRef corev1.LocalObjectReference `json:"secretRef"`
}

// PocketIDInstanceSpec defines the desired state of PocketIDInstance.
// +kubebuilder:validation:XValidation:rule="self.deploymentType == oldSelf.deploymentType",message="deploymentType is immutable"
// +kubebuilder:validation:XValidation:rule="self.deploymentType != 'StatefulSet' || (has(self.persistence) && has(self.persistence.cache) ? has(oldSelf.persistence) && has(oldSelf.persistence.cache) && self.persistence.cache == oldSelf.persistence.cache : !has(oldSelf.persistence) || !has(oldSelf.persistence.cache))",message="persistence.cache is immutable when deploymentType is StatefulSet"
// +kubebuilder:validation:XValidation:rule=`self.deploymentType != 'StatefulSet' || (self.?persistence.enabled.orValue(false) && self.?persistence.existingClaim.orValue("") == "" ? oldSelf.?persistence.enabled.orValue(false) && oldSelf.?persistence.existingClaim.orValue("") == "" && (has(self.persistence.storageClass) ? self.persistence.storageClass : "") == (has(oldSelf.persistence.storageClass) ? oldSelf.persistence.storageClass : "") && self.persistence.size == oldSelf.persistence.size && self.persistence.accessModes == oldSelf.persistence.accessModes : !(oldSelf.?persistence.enabled.orValue(false) && oldSelf.?persistence.existingClaim.orValue("") == ""))`,message="the persistence volumeClaimTemplate (enabled, existingClaim, storageClass, size, accessModes) is immutable when deploymentType is StatefulSet"
// +kubebuilder:validation:XValidation:rule="has(self.external) == has(oldSelf.external)",message="external is immutable; create a new PocketIDInstance to switch modes"
// +kubebuilder:validation:XValidation:rule="!has(self.external) || [self.?ui.assets.logoLight.filePath, self.?ui.assets.logoDark.filePath, self.?ui.assets.emailLogo.filePath, self.?ui.assets.favicon.filePath, self.?ui.assets.squareLogo.filePath, self.?ui.assets.backgroundImage.filePath, self.?ui.assets.defaultProfilePicture.filePath, self.?ui.assets.font.filePath].all(p, !p.hasValue())",message="ui.assets filePath requires a managed instance"
// +kubebuilder:validation:XValidation:rule="has(self.external) || !self.?uiConfigDisabled.orValue(false) || [self.?ui.assets.logoLight.url, self.?ui.assets.logoDark.url, self.?ui.assets.emailLogo.url, self.?ui.assets.favicon.url, self.?ui.assets.squareLogo.url, self.?ui.assets.backgroundImage.url, self.?ui.assets.defaultProfilePicture.url].all(u, !u.hasValue())",message="ui.assets URLs require uiConfigDisabled to be false or unset"
// +kubebuilder:validation:XValidation:rule="!has(self.s3) || !has(self.fileBackend) || self.fileBackend == 's3'",message="fileBackend must be 's3' (or unset) when s3 config is present"
// +kubebuilder:validation:XValidation:rule="!has(self.encryptionKey) || !has(self.encryptionKey.value) || size(self.encryptionKey.value) == 0 || size(self.encryptionKey.value) >= 16",message="encryptionKey value must be at least 16 characters"
// +kubebuilder:validation:XValidation:rule="has(self.external) != has(self.encryptionKey)",message="set exactly one of external (adopt an existing Pocket-ID) or encryptionKey (deploy a new one)"
type PocketIDInstanceSpec struct {
	// Kind of workload to create: Deployment or StatefulSet. Defaults to Deployment and is immutable after creation.
	// +kubebuilder:validation:Enum=Deployment;StatefulSet
	// +kubebuilder:default=Deployment
	// +optional
	DeploymentType string `json:"deploymentType,omitempty"`

	// Number of Pocket-ID pods. Set to 0 to stop a managed instance. Above 1, the operator sets HA_ENABLED=true, which needs a PostgreSQL databaseUrl and the database, s3 or shared-filesystem fileBackend.
	// Turning HA_ENABLED on or off stops every pod first, since pods with and without it can't run side by side.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// PodDisruptionBudget configures the PodDisruptionBudget the operator creates above 1 replica.
	// +optional
	PodDisruptionBudget *PodDisruptionBudgetConfig `json:"podDisruptionBudget,omitempty"`

	// How the Deployment replaces its pods: Recreate at 1 replica and RollingUpdate above, unless set.
	// RollingUpdate also sets HA_ENABLED=true at 1 replica, so the new pod joins before the old one stops, with the same requirements as more replicas.
	// +kubebuilder:validation:Enum=Recreate;RollingUpdate
	// +optional
	UpdateStrategy string `json:"updateStrategy,omitempty"`

	// Francis connects Pocket-ID to a standalone Francis actor runtime instead of the embedded one.
	// +optional
	Francis *FrancisConfig `json:"francis,omitempty"`

	// Container image to run. When unset, the operator uses the latest version tested against this release.
	// +optional
	Image string `json:"image,omitempty"`

	// Encryption key. Required when deploying an instance; omit for external instances.
	// Sets ENCRYPTION_KEY. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	EncryptionKey *SensitiveValue `json:"encryptionKey,omitempty"`

	// External adopts an existing Pocket-ID instead of deploying one. When set, no workload/service/PVC is created and the operator manages OIDC clients, users, and groups on that instance via its API.
	// Mutually exclusive with encryptionKey and the other deployment fields.
	// +optional
	External *ExternalInstanceConfig `json:"external,omitempty"`

	// Database connection string.
	// Sets DB_CONNECTION_STRING. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	DatabaseUrl *SensitiveValue `json:"databaseUrl,omitempty"`

	// Public URL of Pocket-ID.
	// Sets APP_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AppURL string `json:"appUrl,omitempty"`

	// Old public URL of Pocket-ID while moving to a new domain, so existing passkeys keep working. Must be an HTTPS URL without a port or path.
	// Pocket-ID remains exposed on this URL through the operator's HTTPRoute, unless spec.route.hostnames is set without it.
	// Sets PREVIOUS_APP_URL.
	// +kubebuilder:validation:Pattern=`^https://[^/:]+/?$`
	// +optional
	PreviousAppURL string `json:"previousAppUrl,omitempty"`

	// Additional environment variables to set. Uses Kubernetes env var syntax (secretKeyRef, configMapKeyRef, etc.).
	// +optional
	Env []corev1.EnvVar `json:"env,omitempty"`

	// Configures persistence for Pocket-ID. Pocket-ID can be run statelessly; see https://pocket-id-operator.pages.dev/examples/pocketidinstance/#stateless-deployment.
	// If not enabled, an emptyDir is mounted instead.
	// +optional
	Persistence PersistenceConfig `json:"persistence,omitempty"`

	// Pod security context.
	// +optional
	PodSecurityContext *corev1.PodSecurityContext `json:"podSecurityContext,omitempty"`

	// Container security context.
	// +optional
	ContainerSecurityContext *corev1.SecurityContext `json:"containerSecurityContext,omitempty"`

	// Additional labels to add to the workload and pod.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`

	// Additional annotations to add to the workload and pod.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// Pod template to merge with the operator-built pod spec. Operator-managed fields including the pocket-id container always take precedence.
	// +optional
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	PodTemplate *corev1.PodTemplateSpec `json:"podTemplate,omitempty"`

	// Readiness probe configuration.
	// +optional
	ReadinessProbe *corev1.Probe `json:"readinessProbe,omitempty"`

	// Liveness probe configuration.
	// +optional
	LivenessProbe *corev1.Probe `json:"livenessProbe,omitempty"`

	// Startup probe configuration.
	// +optional
	StartupProbe *corev1.Probe `json:"startupProbe,omitempty"`

	// Resource requests and limits for the container.
	// +optional
	Resources corev1.ResourceRequirements `json:"resources,omitempty"`

	// Prometheus metrics configuration. When enabled, the operator injects the required OTEL environment variables and exposes a metrics port on the Service.
	// +optional
	Metrics *MetricsConfig `json:"metrics,omitempty"`

	// Configures an HTTPRoute when enabled. Requires Gateway API CRDs to be installed.
	// +optional
	Route *HTTPRouteConfig `json:"route,omitempty"`

	// TLS terminates HTTPS in the Pocket-ID pod from a mounted certificate Secret.
	// +optional
	TLS *TLSConfig `json:"tls,omitempty"`

	// ServiceTemplate is merged with the operator-built Service spec.
	// Operator-managed fields (the selector and the number, protocol, and appProtocol of the http/metrics ports) always take precedence.
	// +optional
	// +kubebuilder:validation:Schemaless
	// +kubebuilder:pruning:PreserveUnknownFields
	ServiceTemplate *corev1.ServiceSpec `json:"serviceTemplate,omitempty"`

	// File storage backend. Automatically set to "s3" when s3 config is present.
	// Sets FILE_BACKEND. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	FileBackend string `json:"fileBackend,omitempty"`

	// S3 file backend. When present, the operator sets FILE_BACKEND=s3.
	// +optional
	S3 *S3Config `json:"s3,omitempty"`

	// SMTP email transport.
	// +optional
	SMTP *SMTPConfig `json:"smtp,omitempty"`

	// Email notification settings. Requires smtp.
	// +optional
	EmailNotifications *EmailNotificationsConfig `json:"emailNotifications,omitempty"`

	// LDAP authentication. When present, the operator sets LDAP_ENABLED=true.
	// +optional
	LDAP *LDAPConfig `json:"ldap,omitempty"`

	// Logging configuration.
	// +optional
	Logging *LoggingConfig `json:"logging,omitempty"`

	// OpenTelemetry tracing. When present, the operator sets OTEL_TRACES_EXPORTER=otlp.
	// Configure other OTEL_* variables via spec.env.
	// +optional
	Tracing *TracingConfig `json:"tracing,omitempty"`

	// UI settings.
	// +optional
	UI *UIConfig `json:"ui,omitempty"`

	// User registration and account settings.
	// +optional
	UserManagement *UserManagementConfig `json:"userManagement,omitempty"`

	// Passkey restrictions.
	// +optional
	WebAuthn *WebAuthnConfig `json:"webauthn,omitempty"`

	// GeoIP/MaxMind integration for audit log geolocation.
	// +optional
	GeoIP *GeoIPConfig `json:"geoip,omitempty"`

	// Settings of the built-in Pocket ID API. When unset, the operator leaves them to the UI.
	// +optional
	BuiltInAPI *BuiltInAPIConfig `json:"builtInAPI,omitempty"`

	// Audit log retention in days.
	// Sets AUDIT_LOG_RETENTION_DAYS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AuditLogRetentionDays *int32 `json:"auditLogRetentionDays,omitempty"`

	// Forwarding of the audit log to an HTTP collector such as a SIEM.
	// +optional
	AuditLogStream *AuditLogStreamConfig `json:"auditLogStream,omitempty"`

	// Disable anonymous usage analytics.
	// Sets ANALYTICS_DISABLED. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AnalyticsDisabled *bool `json:"analyticsDisabled,omitempty"`

	// Disable version checks.
	// Sets VERSION_CHECK_DISABLED. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	VersionCheckDisabled *bool `json:"versionCheckDisabled,omitempty"`

	// Disable rate limiting. Pocket-ID's rate limits are permissive enough for the operator, so keeping them is recommended.
	// Sets DISABLE_RATE_LIMITING. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	RateLimitingDisabled *bool `json:"rateLimitingDisabled,omitempty"`

	// Allow signing in with another device.
	// Sets DEVICE_LOGIN_ENABLED. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	DeviceLoginEnabled *bool `json:"deviceLoginEnabled,omitempty"`

	// Make the spec the only source of settings: unset ones use Pocket-ID's defaults and the UI can't change them.
	// Sets UI_CONFIG_DISABLED. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	UIConfigDisabled *bool `json:"uiConfigDisabled,omitempty"`

	// Internal base URL for split-horizon DNS.
	// Sets INTERNAL_APP_URL. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	InternalAppURL string `json:"internalAppUrl,omitempty"`

	// Local IPv6 ranges (CIDRs).
	// Sets LOCAL_IPV6_RANGES. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	LocalIPv6Ranges []string `json:"localIPv6Ranges,omitempty"`

	// TrustedProxies configures which proxies Pocket-ID trusts for X-Forwarded-* headers. When unset, the operator trusts the private/loopback ranges if spec.route.enabled is set.
	// Sets TRUST_PROXY. See https://pocket-id.org/docs/configuration/environment-variables#trust_proxy.
	// +optional
	TrustedProxies *TrustedProxiesConfig `json:"trustedProxies,omitempty"`

	// Header the platform in front of Pocket-ID puts the client IP in, e.g. "CF-Connecting-IP".
	// It is trusted from any source, so only set it when all traffic comes through that platform.
	// Sets TRUSTED_PLATFORM. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	TrustedPlatform string `json:"trustedPlatform,omitempty"`

	// Timezone (e.g. "America/New_York").
	// Sets TZ.
	// +optional
	Timezone string `json:"timezone,omitempty"`

	// Allowed OAuth Client ID Metadata Document URLs.
	// JSON-encoded into CIMD_URL_ALLOWLIST. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	CIMDURLAllowlist []string `json:"cimdUrlAllowlist,omitempty"`

	// Allow callback URLs that use plain HTTP.
	// Sets ALLOW_INSECURE_CALLBACK_URLS. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	AllowInsecureCallbackURLs *bool `json:"allowInsecureCallbackUrls,omitempty"`

	// Optional features to show in the admin UI.
	// JSON-encoded into ENABLED_FEATURES. Requires a Pocket-ID release that supports it. See https://pocket-id.org/docs/configuration/environment-variables.
	// +optional
	EnabledFeatures []string `json:"enabledFeatures,omitempty"`

	// Private or reserved destinations Pocket-ID may reach when fetching URLs, per feature.
	// +optional
	OutboundAllowedHosts *OutboundAllowedHostsConfig `json:"outboundAllowedHosts,omitempty"`

	// OIDCClientRotation configures instance-wide throttling of OIDC client secret rotations.
	// +optional
	OIDCClientRotation *OIDCClientRotationConfig `json:"OIDCClientRotation,omitempty"`
}

// OIDCClientRotationConfig controls instance-wide throttling of OIDC client secret rotations.
type OIDCClientRotationConfig struct {
	// MinSpacing is the minimum time between any two client secret rotations on this instance.
	// Prevents a thundering herd when many clients become due simultaneously.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:XValidation:rule="duration(self) > duration('0s')",message="minSpacing must be a positive duration"
	MinSpacing metav1.Duration `json:"minSpacing"`
}

// PocketIDInstanceStatus defines the observed state of PocketIDInstance.
type PocketIDInstanceStatus struct {
	// Image URLs the operator last successfully applied, keyed by asset name.
	// +optional
	AppliedAssetURLs map[string]string `json:"appliedAssetUrls,omitempty"`

	// Version is the current deployed version of the Pocket-ID instance, retrieved from the /api/version/current endpoint.
	// +optional
	Version string `json:"version,omitempty"`

	// StaticAPIKeySecretName is the name of the Secret containing the STATIC_API_KEY.
	// +optional
	StaticAPIKeySecretName string `json:"staticApiKeySecretName,omitempty"`

	// Conditions represent the current state of the Instance resource.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastRotatedClientSecret is the timestamp of the most recent OIDC client secret rotation on this instance.
	// Used to enforce spec.OIDCClientRotation.minSpacing.
	// +optional
	LastRotatedClientSecret *metav1.Time `json:"lastRotatedClientSecret,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=pidinstance
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PocketIDInstance is the Schema for the pocketidinstances API.
type PocketIDInstance struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of PocketIDInstance.
	// +required
	Spec PocketIDInstanceSpec `json:"spec"`

	// status defines the observed state of PocketIDInstance.
	// +optional
	Status PocketIDInstanceStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// PocketIDInstanceList contains a list of PocketIDInstance.
type PocketIDInstanceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []PocketIDInstance `json:"items"`
}
