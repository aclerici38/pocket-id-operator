package instance

import (
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// defaultTrustProxyRanges is the TRUST_PROXY value the operator applies when it
// manages the instance's route (spec.route.enabled) and the user has not set an
// explicit value. It trusts the private/loopback ranges that all mainstream pod
// networks fall within.
const defaultTrustProxyRanges = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,127.0.0.1/32,::1/128,fd00::/8"

// effectiveTrustProxy resolves the TRUST_PROXY value from spec.trustedProxies.
// The operator defaults to "false" (Pocket-ID's own default of trusting no proxy
// headers), with one exception:
// When the operator manages the route, the pod's immediate upstream is the in-cluster
// gateway, so it defaults to the private ranges. Explicit spec.trustedProxies
// always wins:
//   - unset, operator-managed route: the private-range default
//   - unset, no managed route: "false"
//   - enabled=false: "false"
//   - enabled=true, no CIDRs: "true" (trust all upstreams)
//   - enabled=true, with CIDRs: the CIDRs joined by comma
func effectiveTrustProxy(instance *pocketidinternalv1alpha1.PocketIDInstance) string {
	tp := instance.Spec.TrustedProxies
	if tp == nil {
		if instance.Spec.Route != nil && instance.Spec.Route.Enabled {
			return defaultTrustProxyRanges
		}
		return "false"
	}
	if !tp.Enabled {
		return "false"
	}
	if len(tp.CIDRs) == 0 {
		return "true"
	}
	return strings.Join(tp.CIDRs, ",")
}

// buildEnvVars constructs the full list of environment variables for a PocketIDInstance container.
// Order matters: operator-managed vars first, then spec-derived vars, then user's spec.env last (can override).
func buildEnvVars(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	env := buildCoreEnv(instance)
	env = append(env, buildTLSEnv(instance)...)
	env = append(env, buildMetricsEnv(instance)...)
	env = append(env, buildFileBackendEnv(instance)...)
	env = append(env, buildS3Env(instance)...)
	env = append(env, buildSMTPEnv(instance)...)
	env = append(env, buildEmailNotificationsEnv(instance)...)
	env = append(env, buildLDAPEnv(instance)...)
	env = append(env, buildLoggingEnv(instance)...)
	env = append(env, buildTracingEnv(instance)...)
	env = append(env, buildUIEnv(instance)...)
	env = append(env, buildUserManagementEnv(instance)...)
	env = append(env, buildWebAuthnEnv(instance)...)
	env = append(env, buildOIDCEnv(instance)...)
	env = append(env, buildOutboundAllowedHostsEnv(instance)...)
	env = append(env, buildGeoIPEnv(instance)...)
	env = append(env, buildAuditLogStreamEnv(instance)...)
	env = append(env, buildStandaloneEnv(instance)...)
	env = append(env, buildClusterEnv(instance)...)

	// User-provided env vars replace any operator-set var of the same name. Server-side apply
	// rejects duplicate names, and appending them last keeps $(VAR) references to operator vars working.
	env = slices.DeleteFunc(env, func(e corev1.EnvVar) bool {
		return slices.ContainsFunc(instance.Spec.Env, func(u corev1.EnvVar) bool { return u.Name == e.Name })
	})
	return append(env, instance.Spec.Env...)
}

func buildCoreEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	var env []corev1.EnvVar
	if instance.Spec.EncryptionKey != nil {
		env = append(env, sensitiveValueToEnvVar(envEncryptionKey, instance.Spec.EncryptionKey))
	}
	env = append(env, corev1.EnvVar{Name: envTrustProxy, Value: effectiveTrustProxy(instance)})

	if instance.Spec.DatabaseUrl != nil {
		env = append(env, sensitiveValueToEnvVar(envDBConnectionString, instance.Spec.DatabaseUrl))
	}

	if instance.Spec.AppURL != "" {
		env = append(env, corev1.EnvVar{Name: envAppURL, Value: instance.Spec.AppURL})
	}
	if instance.Spec.PreviousAppURL != "" {
		env = append(env, corev1.EnvVar{Name: "PREVIOUS_APP_URL", Value: instance.Spec.PreviousAppURL})
	}

	// Rate limiting is on by default; opt out via spec.rateLimitingDisabled.
	if instance.Spec.RateLimitingDisabled != nil {
		env = append(env, corev1.EnvVar{Name: "DISABLE_RATE_LIMITING", Value: fmt.Sprintf("%t", *instance.Spec.RateLimitingDisabled)})
	}

	// Static API key for operator authentication
	staticAPIKeySecret := common.StaticAPIKeySecretName(instance.Name)
	env = append(env, corev1.EnvVar{
		Name: envStaticAPIKey,
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{
					Name: staticAPIKeySecret,
				},
				Key: "token",
			},
		},
	})

	return env
}

// buildTLSEnv points Pocket-ID at the mounted certificate. The _FILE variants are
// preferred over the inline TLS_CERT/TLS_KEY pair because Pocket-ID watches them and
// reloads the certificate in place, so renewals need no pod restart.
func buildTLSEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.TLS == nil {
		return nil
	}
	return []corev1.EnvVar{
		{Name: "TLS_CERT_FILE", Value: path.Join(tlsMountPath, corev1.TLSCertKey)},
		{Name: "TLS_KEY_FILE", Value: path.Join(tlsMountPath, corev1.TLSPrivateKeyKey)},
	}
}

func buildMetricsEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.Metrics == nil || !instance.Spec.Metrics.Enabled {
		return nil
	}
	metricsPort := cmp.Or(instance.Spec.Metrics.Port, defaultMetricsPort)
	return []corev1.EnvVar{
		{Name: "OTEL_METRICS_EXPORTER", Value: "prometheus"},
		{Name: "OTEL_EXPORTER_PROMETHEUS_HOST", Value: "0.0.0.0"},
		{Name: "OTEL_EXPORTER_PROMETHEUS_PORT", Value: fmt.Sprintf("%d", metricsPort)},
	}
}

func buildFileBackendEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	// When S3 config is present, buildS3Env sets FILE_BACKEND=s3
	if instance.Spec.S3 != nil {
		return nil
	}
	if instance.Spec.FileBackend != "" {
		return []corev1.EnvVar{
			{Name: "FILE_BACKEND", Value: instance.Spec.FileBackend},
		}
	}
	return nil
}

func buildS3Env(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.S3 == nil {
		return nil
	}
	s3 := instance.Spec.S3
	env := []corev1.EnvVar{
		{Name: "FILE_BACKEND", Value: "s3"},
		{Name: "S3_BUCKET", Value: s3.Bucket},
		{Name: "S3_REGION", Value: s3.Region},
	}
	if s3.Endpoint != "" {
		env = append(env, corev1.EnvVar{Name: "S3_ENDPOINT", Value: s3.Endpoint})
	}
	env = append(env, sensitiveValueToEnvVar("S3_ACCESS_KEY_ID", &s3.AccessKeyID))
	env = append(env, sensitiveValueToEnvVar("S3_SECRET_ACCESS_KEY", &s3.SecretAccessKey))
	if s3.ForcePathStyle != nil {
		env = append(env, corev1.EnvVar{Name: "S3_FORCE_PATH_STYLE", Value: fmt.Sprintf("%t", *s3.ForcePathStyle)})
	}
	if s3.DisableDefaultIntegrityChecks != nil {
		env = append(env, corev1.EnvVar{Name: "S3_DISABLE_DEFAULT_INTEGRITY_CHECKS", Value: fmt.Sprintf("%t", *s3.DisableDefaultIntegrityChecks)})
	}
	return env
}

func buildSMTPEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.SMTP == nil {
		return nil
	}
	smtp := instance.Spec.SMTP
	env := []corev1.EnvVar{
		{Name: "SMTP_ENABLED", Value: "true"},
		{Name: "SMTP_HOST", Value: smtp.Host},
		{Name: "SMTP_PORT", Value: fmt.Sprintf("%d", smtp.Port)},
		{Name: "SMTP_FROM", Value: smtp.From},
	}
	if smtp.User != "" {
		env = append(env, corev1.EnvVar{Name: "SMTP_USER", Value: smtp.User})
	}
	if smtp.Password != nil {
		env = append(env, sensitiveValueToEnvVar("SMTP_PASSWORD", smtp.Password))
	}
	if smtp.TLS != "" {
		env = append(env, corev1.EnvVar{Name: "SMTP_TLS", Value: smtp.TLS})
	}
	if smtp.SkipCertVerify != nil {
		env = append(env, corev1.EnvVar{Name: "SMTP_SKIP_CERT_VERIFY", Value: fmt.Sprintf("%t", *smtp.SkipCertVerify)})
	}
	return env
}

func buildEmailNotificationsEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.EmailNotifications == nil {
		return nil
	}
	en := instance.Spec.EmailNotifications
	var env []corev1.EnvVar
	if en.LoginCodes != "" {
		env = append(env, corev1.EnvVar{Name: "EMAIL_LOGIN_CODES", Value: en.LoginCodes})
	}
	if en.LoginCodesForAdmins != nil {
		env = append(env, corev1.EnvVar{Name: "EMAIL_LOGIN_CODES_FOR_ADMINS", Value: fmt.Sprintf("%t", *en.LoginCodesForAdmins)})
	}
	if en.VerificationMode != "" {
		env = append(env, corev1.EnvVar{Name: "EMAIL_VERIFICATION", Value: en.VerificationMode})
	}
	return env
}

func buildLDAPEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.LDAP == nil {
		return nil
	}
	ldap := instance.Spec.LDAP
	env := []corev1.EnvVar{
		{Name: "LDAP_ENABLED", Value: "true"},
		{Name: "LDAP_URL", Value: ldap.URL},
		{Name: "LDAP_BIND_DN", Value: ldap.BindDN},
		sensitiveValueToEnvVar("LDAP_BIND_PASSWORD", &ldap.BindPassword),
		{Name: "LDAP_BASE", Value: ldap.Base},
	}
	if ldap.SkipCertVerify != nil {
		env = append(env, corev1.EnvVar{Name: "LDAP_SKIP_CERT_VERIFY", Value: fmt.Sprintf("%t", *ldap.SkipCertVerify)})
	}
	if ldap.SoftDeleteUsers != nil {
		env = append(env, corev1.EnvVar{Name: "LDAP_SOFT_DELETE_USERS", Value: fmt.Sprintf("%t", *ldap.SoftDeleteUsers)})
	}
	if ldap.AllowProfilePictureOverride != nil {
		env = append(env, corev1.EnvVar{Name: "LDAP_ALLOW_PROFILE_PICTURE_OVERRIDE", Value: fmt.Sprintf("%t", *ldap.AllowProfilePictureOverride)})
	}
	if ldap.AdminGroupName != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ADMIN_GROUP_NAME", Value: ldap.AdminGroupName})
	}
	if ldap.UserSearchFilter != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_USER_SEARCH_FILTER", Value: ldap.UserSearchFilter})
	}
	if ldap.UserGroupSearchFilter != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_USER_GROUP_SEARCH_FILTER", Value: ldap.UserGroupSearchFilter})
	}
	if ldap.AttributeMapping != nil {
		env = append(env, buildLDAPAttributeMappingEnv(ldap.AttributeMapping)...)
	}
	return env
}

func buildLDAPAttributeMappingEnv(am *pocketidinternalv1alpha1.LDAPAttributeMappingConfig) []corev1.EnvVar {
	var env []corev1.EnvVar
	if am.UserUniqueIdentifier != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_UNIQUE_IDENTIFIER", Value: am.UserUniqueIdentifier})
	}
	if am.UserUsername != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_USERNAME", Value: am.UserUsername})
	}
	if am.UserEmail != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_EMAIL", Value: am.UserEmail})
	}
	if am.UserFirstName != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_FIRST_NAME", Value: am.UserFirstName})
	}
	if am.UserLastName != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_LAST_NAME", Value: am.UserLastName})
	}
	if am.UserDisplayName != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_DISPLAY_NAME", Value: am.UserDisplayName})
	}
	if am.UserProfilePicture != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_PROFILE_PICTURE", Value: am.UserProfilePicture})
	}
	if am.UserLanguage != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_USER_LANGUAGE", Value: am.UserLanguage})
	}
	if am.GroupMember != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_GROUP_MEMBER", Value: am.GroupMember})
	}
	if am.GroupUniqueIdentifier != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_GROUP_UNIQUE_IDENTIFIER", Value: am.GroupUniqueIdentifier})
	}
	if am.GroupName != "" {
		env = append(env, corev1.EnvVar{Name: "LDAP_ATTRIBUTE_GROUP_NAME", Value: am.GroupName})
	}
	return env
}

func buildLoggingEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.Logging == nil {
		return nil
	}
	var env []corev1.EnvVar
	if instance.Spec.Logging.Level != "" {
		env = append(env, corev1.EnvVar{Name: "LOG_LEVEL", Value: instance.Spec.Logging.Level})
	}
	if instance.Spec.Logging.JSON != nil {
		env = append(env, corev1.EnvVar{Name: "LOG_JSON", Value: fmt.Sprintf("%t", *instance.Spec.Logging.JSON)})
	}
	if instance.Spec.Logging.QueryArgs != nil {
		env = append(env, corev1.EnvVar{Name: "LOG_QUERY_ARGS", Value: fmt.Sprintf("%t", *instance.Spec.Logging.QueryArgs)})
	}
	return env
}

func buildTracingEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.Tracing == nil {
		return nil
	}
	env := []corev1.EnvVar{
		{Name: "OTEL_TRACES_EXPORTER", Value: "otlp"},
	}
	if instance.Spec.Tracing.Endpoint != "" {
		env = append(env, corev1.EnvVar{Name: "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", Value: instance.Spec.Tracing.Endpoint})
	}
	return env
}

func buildUIEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.UI == nil {
		return nil
	}
	ui := instance.Spec.UI
	var env []corev1.EnvVar
	if a := ui.Assets; a != nil {
		for _, image := range images(a) {
			if image.UIImage != nil && image.FilePath != "" {
				env = append(env, corev1.EnvVar{Name: image.env, Value: image.FilePath})
			}
		}
		if a.Font != nil {
			env = append(env, corev1.EnvVar{Name: "FONT_PATH", Value: a.Font.FilePath})
		}
	}
	if ui.Appearance != nil {
		env = append(env, corev1.EnvVar{Name: "APPEARANCE", Value: string(ui.Appearance.Raw)})
	}
	if ui.AppName != "" {
		env = append(env, corev1.EnvVar{Name: "APP_NAME", Value: ui.AppName})
	}
	if ui.SessionDuration != nil {
		env = append(env, corev1.EnvVar{Name: "SESSION_DURATION", Value: fmt.Sprintf("%d", *ui.SessionDuration)})
	}
	if ui.HomePageURL != "" {
		env = append(env, corev1.EnvVar{Name: "HOME_PAGE_URL", Value: ui.HomePageURL})
	}
	if ui.IconLibraryURL != "" {
		env = append(env, corev1.EnvVar{Name: "ICON_LIBRARY_URL", Value: ui.IconLibraryURL})
	}
	return env
}

func buildUserManagementEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.UserManagement == nil {
		return nil
	}
	um := instance.Spec.UserManagement
	var env []corev1.EnvVar
	if um.EmailsVerified != nil {
		env = append(env, corev1.EnvVar{Name: "EMAILS_VERIFIED", Value: fmt.Sprintf("%t", *um.EmailsVerified)})
	}
	if um.AllowOwnAccountEdit != nil {
		env = append(env, corev1.EnvVar{Name: "ALLOW_OWN_ACCOUNT_EDIT", Value: fmt.Sprintf("%t", *um.AllowOwnAccountEdit)})
	}
	if um.RequireUserEmail != nil {
		env = append(env, corev1.EnvVar{Name: "REQUIRE_USER_EMAIL", Value: fmt.Sprintf("%t", *um.RequireUserEmail)})
	}
	if um.AllowUserSignups != "" {
		env = append(env, corev1.EnvVar{Name: "ALLOW_USER_SIGNUPS", Value: um.AllowUserSignups})
	}
	if len(um.SignupDefaultCustomClaims) > 0 {
		// Pocket-ID reads SIGNUP_DEFAULT_CUSTOM_CLAIMS as a JSON-encoded array of {key, value} objects.
		claims, _ := json.Marshal(um.SignupDefaultCustomClaims)
		env = append(env, corev1.EnvVar{Name: "SIGNUP_DEFAULT_CUSTOM_CLAIMS", Value: string(claims)})
	}
	if len(um.SignupDefaultUserGroupIDs) > 0 {
		// Pocket-ID reads SIGNUP_DEFAULT_USER_GROUP_IDS as a JSON-encoded array of strings.
		groupIDs, _ := json.Marshal(um.SignupDefaultUserGroupIDs)
		env = append(env, corev1.EnvVar{Name: "SIGNUP_DEFAULT_USER_GROUP_IDS", Value: string(groupIDs)})
	}
	return env
}

func buildWebAuthnEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.WebAuthn == nil {
		return nil
	}
	wa := instance.Spec.WebAuthn
	var env []corev1.EnvVar
	if wa.UserVerification != "" {
		env = append(env, corev1.EnvVar{Name: "WEBAUTHN_USER_VERIFICATION", Value: wa.UserVerification})
	}
	if wa.AllowSyncedPasskeys != nil {
		env = append(env, corev1.EnvVar{Name: "WEBAUTHN_ALLOW_SYNCED_PASSKEYS", Value: fmt.Sprintf("%t", *wa.AllowSyncedPasskeys)})
	}
	if wa.AuthenticatorAttachment != "" {
		env = append(env, corev1.EnvVar{Name: "WEBAUTHN_AUTHENTICATOR_ATTACHMENT", Value: wa.AuthenticatorAttachment})
	}
	if wa.Attestation != "" {
		env = append(env, corev1.EnvVar{Name: "WEBAUTHN_ATTESTATION", Value: wa.Attestation})
	}
	if wa.FidoMDSURL != "" {
		env = append(env, corev1.EnvVar{Name: "FIDO_MDS_URL", Value: wa.FidoMDSURL})
	}
	if wa.FidoCMDSURL != "" {
		env = append(env, corev1.EnvVar{Name: "FIDO_CMDS_URL", Value: wa.FidoCMDSURL})
	}
	if len(wa.AllowedFrameAncestors) > 0 {
		env = append(env, corev1.EnvVar{Name: "ALLOWED_FRAME_ANCESTORS", Value: strings.Join(wa.AllowedFrameAncestors, ",")})
	}
	return env
}

// buildOIDCEnv emits the OAuth Client ID Metadata Document allowlist and the insecure
// callback URL toggle. Pocket-ID reads CIMD_URL_ALLOWLIST as a JSON-encoded array of strings.
func buildOIDCEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	var env []corev1.EnvVar
	if len(instance.Spec.CIMDURLAllowlist) > 0 {
		// Marshalling a []string cannot fail.
		allowlist, _ := json.Marshal(instance.Spec.CIMDURLAllowlist)
		env = append(env, corev1.EnvVar{Name: "CIMD_URL_ALLOWLIST", Value: string(allowlist)})
	}
	if instance.Spec.AllowInsecureCallbackURLs != nil {
		env = append(env, corev1.EnvVar{Name: "ALLOW_INSECURE_CALLBACK_URLS", Value: fmt.Sprintf("%t", *instance.Spec.AllowInsecureCallbackURLs)})
	}
	return env
}

func buildOutboundAllowedHostsEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	oa := instance.Spec.OutboundAllowedHosts
	if oa == nil {
		return nil
	}
	var env []corev1.EnvVar
	// A slice rather than a map keeps the env order stable across reconciles
	for _, h := range []struct {
		name  string
		hosts []string
	}{
		{"OUTBOUND_ALLOWED_HOSTS_APPLICATION_IMAGE", oa.ApplicationImage},
		{"OUTBOUND_ALLOWED_HOSTS_CLIENT_LOGO", oa.ClientLogo},
		{"OUTBOUND_ALLOWED_HOSTS_CLIENT_METADATA", oa.ClientMetadata},
		{"OUTBOUND_ALLOWED_HOSTS_SCIM", oa.SCIM},
		{"OUTBOUND_ALLOWED_HOSTS_BACKCHANNEL_LOGOUT", oa.BackchannelLogout},
		{"OUTBOUND_ALLOWED_HOSTS_FEDERATED_JWKS", oa.FederatedJWKS},
		{"OUTBOUND_ALLOWED_HOSTS_LDAP_PICTURE", oa.LDAPPicture},
	} {
		if len(h.hosts) > 0 {
			env = append(env, corev1.EnvVar{Name: h.name, Value: strings.Join(h.hosts, ",")})
		}
	}
	return env
}

func buildGeoIPEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	if instance.Spec.GeoIP == nil {
		return nil
	}
	geo := instance.Spec.GeoIP
	var env []corev1.EnvVar
	if geo.MaxmindLicenseKey != nil {
		env = append(env, sensitiveValueToEnvVar("MAXMIND_LICENSE_KEY", geo.MaxmindLicenseKey))
	}
	if geo.DBPath != "" {
		env = append(env, corev1.EnvVar{Name: "GEOLITE_DB_PATH", Value: geo.DBPath})
	}
	if geo.DBURL != nil {
		env = append(env, sensitiveValueToEnvVar("GEOLITE_DB_URL", geo.DBURL))
	}
	if geo.CloudflareLocationHeaders != nil {
		env = append(env, corev1.EnvVar{Name: "CLOUDFLARE_LOCATION_HEADERS", Value: fmt.Sprintf("%t", *geo.CloudflareLocationHeaders)})
	}
	return env
}

func buildAuditLogStreamEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	s := instance.Spec.AuditLogStream
	if s == nil {
		return nil
	}
	env := []corev1.EnvVar{sensitiveValueToEnvVar("AUDIT_LOG_STREAM_URL", &s.URL)}
	if s.Key != nil {
		env = append(env, sensitiveValueToEnvVar("AUDIT_LOG_STREAM_KEY", s.Key))
	}
	if s.AuthHeader != "" {
		env = append(env, corev1.EnvVar{Name: "AUDIT_LOG_STREAM_AUTH_HEADER", Value: s.AuthHeader})
	}
	if s.Format != "" {
		env = append(env, corev1.EnvVar{Name: "AUDIT_LOG_STREAM_FORMAT", Value: s.Format})
	}
	return env
}

func buildStandaloneEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	var env []corev1.EnvVar
	if instance.Spec.AuditLogRetentionDays != nil {
		env = append(env, corev1.EnvVar{Name: "AUDIT_LOG_RETENTION_DAYS", Value: fmt.Sprintf("%d", *instance.Spec.AuditLogRetentionDays)})
	}
	if instance.Spec.AnalyticsDisabled != nil {
		env = append(env, corev1.EnvVar{Name: "ANALYTICS_DISABLED", Value: fmt.Sprintf("%t", *instance.Spec.AnalyticsDisabled)})
	}
	if instance.Spec.VersionCheckDisabled != nil {
		env = append(env, corev1.EnvVar{Name: "VERSION_CHECK_DISABLED", Value: fmt.Sprintf("%t", *instance.Spec.VersionCheckDisabled)})
	}
	if instance.Spec.DeviceLoginEnabled != nil {
		env = append(env, corev1.EnvVar{Name: "DEVICE_LOGIN_ENABLED", Value: fmt.Sprintf("%t", *instance.Spec.DeviceLoginEnabled)})
	}
	if instance.Spec.UIConfigDisabled != nil {
		env = append(env, corev1.EnvVar{Name: "UI_CONFIG_DISABLED", Value: fmt.Sprintf("%t", *instance.Spec.UIConfigDisabled)})
	}
	if instance.Spec.TrustedPlatform != "" {
		env = append(env, corev1.EnvVar{Name: "TRUSTED_PLATFORM", Value: instance.Spec.TrustedPlatform})
	}
	if instance.Spec.InternalAppURL != "" {
		env = append(env, corev1.EnvVar{Name: "INTERNAL_APP_URL", Value: instance.Spec.InternalAppURL})
	}
	if c := instance.Spec.Persistence.Cache; c != nil && c.Path != "" {
		env = append(env, corev1.EnvVar{Name: "CACHE_PATH", Value: c.Path})
	}
	if len(instance.Spec.LocalIPv6Ranges) > 0 {
		env = append(env, corev1.EnvVar{Name: "LOCAL_IPV6_RANGES", Value: strings.Join(instance.Spec.LocalIPv6Ranges, ",")})
	}
	if instance.Spec.Timezone != "" {
		env = append(env, corev1.EnvVar{Name: "TZ", Value: instance.Spec.Timezone})
	}
	if len(instance.Spec.EnabledFeatures) > 0 {
		// Pocket-ID reads ENABLED_FEATURES as a JSON-encoded array of strings.
		features, _ := json.Marshal(instance.Spec.EnabledFeatures)
		env = append(env, corev1.EnvVar{Name: "ENABLED_FEATURES", Value: string(features)})
	}
	return env
}

// haEnabled reports whether pods run side by side: more than one replica, or one rolling to its replacement.
func haEnabled(instance *pocketidinternalv1alpha1.PocketIDInstance) bool {
	return ptr.Deref(instance.Spec.Replicas, 1) > 1 || instance.Spec.UpdateStrategy == string(appsv1.RollingUpdateDeploymentStrategyType)
}

// buildClusterEnv sets HA_ENABLED and the standalone Francis runtime. Either way other hosts dial this pod,
// so CLUSTER_ADDRESS is the pod IP instead of Pocket-ID's guess from the network interfaces.
func buildClusterEnv(instance *pocketidinternalv1alpha1.PocketIDInstance) []corev1.EnvVar {
	var env []corev1.EnvVar
	if haEnabled(instance) {
		env = append(env, corev1.EnvVar{Name: "HA_ENABLED", Value: "true"})
	}
	if f := instance.Spec.Francis; f != nil {
		env = append(env, corev1.EnvVar{Name: "FRANCIS_RUNTIME_ADDRESS", Value: strings.Join(f.Addresses, ",")})
		if f.HostPSK != nil {
			env = append(env, sensitiveValueToEnvVar("FRANCIS_HOST_PSK", f.HostPSK))
		}
		if f.HostJWTFile != "" {
			env = append(env, corev1.EnvVar{Name: "FRANCIS_HOST_JWT_FILE", Value: f.HostJWTFile})
		}
		if f.CA != nil {
			env = append(env, sensitiveValueToEnvVar("FRANCIS_CA", f.CA))
		}
	}
	if len(env) == 0 {
		return nil
	}
	return append(env, corev1.EnvVar{Name: "CLUSTER_ADDRESS", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}})
}

// sensitiveValueToEnvVar converts a SensitiveValue to a corev1.EnvVar.
func sensitiveValueToEnvVar(name string, sv *pocketidinternalv1alpha1.SensitiveValue) corev1.EnvVar {
	e := corev1.EnvVar{Name: name}
	if sv.ValueFrom != nil {
		e.ValueFrom = sv.ValueFrom
	} else {
		e.Value = sv.Value
	}
	return e
}
