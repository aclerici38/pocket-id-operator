package instance

import (
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/utils/ptr"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

// helper to find an env var by name in a slice
func findEnv(envs []corev1.EnvVar, name string) *corev1.EnvVar {
	for i := range envs {
		if envs[i].Name == name {
			return &envs[i]
		}
	}
	return nil
}

func requireEnv(t *testing.T, envs []corev1.EnvVar, name, expectedValue string) {
	t.Helper()
	e := findEnv(envs, name)
	if e == nil {
		t.Errorf("expected env var %s to be set", name)
		return
	}
	if e.Value != expectedValue {
		t.Errorf("env %s: got %q, want %q", name, e.Value, expectedValue)
	}
}

func requireEnvFromSecret(t *testing.T, envs []corev1.EnvVar, name, secretName, secretKey string) {
	t.Helper()
	e := findEnv(envs, name)
	if e == nil {
		t.Errorf("expected env var %s to be set", name)
		return
	}
	if e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil {
		t.Errorf("env %s: expected secretKeyRef, got value=%q", name, e.Value)
		return
	}
	if e.ValueFrom.SecretKeyRef.Name != secretName {
		t.Errorf("env %s secretKeyRef.Name: got %q, want %q", name, e.ValueFrom.SecretKeyRef.Name, secretName)
	}
	if e.ValueFrom.SecretKeyRef.Key != secretKey {
		t.Errorf("env %s secretKeyRef.Key: got %q, want %q", name, e.ValueFrom.SecretKeyRef.Key, secretKey)
	}
}

func requireEnvAbsent(t *testing.T, envs []corev1.EnvVar, name string) {
	t.Helper()
	if findEnv(envs, name) != nil {
		t.Errorf("expected env var %s to be absent", name)
	}
}

func minimalInstance() *pocketidinternalv1alpha1.PocketIDInstance {
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "test-instance"
	inst.Namespace = "default"
	inst.Spec.EncryptionKey = &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key-32chars!!!!!"}
	return inst
}

func TestBuildEnvVars_CoreAlwaysSet(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.AppURL = "https://id.example.com"
	inst.Spec.PreviousAppURL = "https://old.example.com"

	env := buildEnvVars(inst)

	requireEnv(t, env, "ENCRYPTION_KEY", "test-encryption-key-32chars!!!!!")
	// TRUST_PROXY defaults to "false" (Pocket-ID's own default) unless the instance
	// is behind an operator-managed route or explicitly configured via
	// spec.trustedProxies.
	requireEnv(t, env, "TRUST_PROXY", "false")
	requireEnvAbsent(t, env, "DISABLE_RATE_LIMITING")
	requireEnv(t, env, "APP_URL", "https://id.example.com")
	requireEnv(t, env, "PREVIOUS_APP_URL", "https://old.example.com")
	requireEnvFromSecret(t, env, "STATIC_API_KEY", "test-instance-static-api-key", "token")
	requireEnvAbsent(t, env, "HA_ENABLED")
	requireEnvAbsent(t, env, "CLUSTER_ADDRESS")
	requireEnvAbsent(t, env, "FRANCIS_RUNTIME_ADDRESS")
}

func TestBuildEnvVars_Cluster(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Francis = &pocketidinternalv1alpha1.FrancisConfig{
		Addresses: []string{"francis-0.francis-headless:7400", "francis-1.francis-headless:7400"},
		HostPSK: &pocketidinternalv1alpha1.SensitiveValue{ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "francis"}, Key: "psk",
		}}},
		HostJWTFile: "/var/run/secrets/francis/token",
		CA:          &pocketidinternalv1alpha1.SensitiveValue{Value: "ca-pem"},
	}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "HA_ENABLED")
	requireEnv(t, env, "FRANCIS_RUNTIME_ADDRESS", "francis-0.francis-headless:7400,francis-1.francis-headless:7400")
	requireEnvFromSecret(t, env, "FRANCIS_HOST_PSK", "francis", "psk")
	requireEnv(t, env, "FRANCIS_HOST_JWT_FILE", "/var/run/secrets/francis/token")
	requireEnv(t, env, "FRANCIS_CA", "ca-pem")
	if e := findEnv(env, "CLUSTER_ADDRESS"); e == nil || e.ValueFrom == nil || e.ValueFrom.FieldRef.FieldPath != "status.podIP" {
		t.Errorf("CLUSTER_ADDRESS: got %+v, want the pod IP", e)
	}

	inst.Spec.Francis = nil
	inst.Spec.UpdateStrategy = "RollingUpdate"
	requireEnv(t, buildEnvVars(inst), "HA_ENABLED", "true")
	inst.Spec.UpdateStrategy = ""
	inst.Spec.Replicas = new(int32(3))
	env = buildEnvVars(inst)
	requireEnv(t, env, "HA_ENABLED", "true")
	requireEnvAbsent(t, env, "FRANCIS_RUNTIME_ADDRESS")
	if findEnv(env, "CLUSTER_ADDRESS") == nil {
		t.Error("expected CLUSTER_ADDRESS to be set")
	}
}

func TestBuildEnvVars_TrustProxyDefaultsToPrivateRangesWithRoute(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", defaultTrustProxyRanges)
}

func TestBuildEnvVars_TrustProxyFalseWhenRouteDisabled(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: false}

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "false")
}

func TestBuildEnvVars_TrustProxyFalseByDefault(t *testing.T) {
	inst := minimalInstance()

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "false")
}

func TestBuildEnvVars_TrustProxyDisabledOverridesRoute(t *testing.T) {
	inst := minimalInstance()
	// Explicit disable wins even when a route is managed.
	inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}
	inst.Spec.TrustedProxies = &pocketidinternalv1alpha1.TrustedProxiesConfig{Enabled: false}

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "false")
}

func TestBuildEnvVars_TrustProxyEnabledNoCIDRs(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TrustedProxies = &pocketidinternalv1alpha1.TrustedProxiesConfig{Enabled: true}

	// enabled=true with no CIDRs maps to "true", matching upstream's trust-all
	// TRUST_PROXY=true semantics.
	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "true")
}

func TestBuildEnvVars_TrustProxyEnabledWithCIDRs(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TrustedProxies = &pocketidinternalv1alpha1.TrustedProxiesConfig{
		Enabled: true,
		CIDRs:   []string{"10.1.2.0/24", "192.168.1.10"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "10.1.2.0/24,192.168.1.10")
}

func TestBuildEnvVars_TrustProxyTrustAll(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TrustedProxies = &pocketidinternalv1alpha1.TrustedProxiesConfig{
		Enabled: true,
		CIDRs:   []string{"0.0.0.0/0", "::/0"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "TRUST_PROXY", "0.0.0.0/0,::/0")
}

func TestBuildEnvVars_RateLimitingDisabled(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.RateLimitingDisabled = new(true)

	env := buildEnvVars(inst)
	requireEnv(t, env, "DISABLE_RATE_LIMITING", "true")
}

func TestBuildEnvVars_EncryptionKeyAbsentWhenNil(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.EncryptionKey = nil

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "ENCRYPTION_KEY")
}

func TestBuildEnvVars_CIMDURLAllowlist(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.CIMDURLAllowlist = []string{
		"https://apps.example.com/*/client-metadata.json",
		`https://quo"ted.example.com/meta.json`,
	}

	requireEnv(t, buildEnvVars(inst), "CIMD_URL_ALLOWLIST",
		`["https://apps.example.com/*/client-metadata.json","https://quo\"ted.example.com/meta.json"]`)
}

func TestBuildEnvVars_EnabledFeatures(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.EnabledFeatures = []string{"scim", "apiKeys"}

	env := buildEnvVars(inst)
	requireEnv(t, env, "ENABLED_FEATURES", `["scim","apiKeys"]`)
}

func TestBuildEnvVars_EnabledFeaturesAbsentWhenEmpty(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.EnabledFeatures = []string{}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "ENABLED_FEATURES")
}

func TestBuildEnvVars_CachePathAbsentWhenUnset(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Persistence.Cache = &pocketidinternalv1alpha1.CacheConfig{Enabled: true}

	requireEnvAbsent(t, buildEnvVars(inst), "CACHE_PATH")
}

func TestBuildEnvVars_OutboundAllowedHosts(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.OutboundAllowedHosts = &pocketidinternalv1alpha1.OutboundAllowedHostsConfig{
		ApplicationImage:  []string{"assets.example.com", "10.0.0.0/8"},
		ClientLogo:        []string{"logos.example.com", "*.cdn.example.com"},
		ClientMetadata:    []string{"10.0.0.0/8"},
		SCIM:              []string{"none"},
		BackchannelLogout: []string{"private", "loopback"},
		FederatedJWKS:     []string{"kubernetes.default.svc"},
		LDAPPicture:       []string{"192.168.1.10"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_APPLICATION_IMAGE", "assets.example.com,10.0.0.0/8")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_CLIENT_LOGO", "logos.example.com,*.cdn.example.com")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_CLIENT_METADATA", "10.0.0.0/8")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_SCIM", "none")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_BACKCHANNEL_LOGOUT", "private,loopback")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_FEDERATED_JWKS", "kubernetes.default.svc")
	requireEnv(t, env, "OUTBOUND_ALLOWED_HOSTS_LDAP_PICTURE", "192.168.1.10")
}

func TestBuildEnvVars_OutboundAllowedHostsAbsentWhenEmpty(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.OutboundAllowedHosts = &pocketidinternalv1alpha1.OutboundAllowedHostsConfig{SCIM: []string{}}

	env := buildEnvVars(inst)
	for _, name := range []string{"CLIENT_LOGO", "CLIENT_METADATA", "SCIM", "BACKCHANNEL_LOGOUT", "FEDERATED_JWKS", "LDAP_PICTURE"} {
		requireEnvAbsent(t, env, "OUTBOUND_ALLOWED_HOSTS_"+name)
	}
}

func TestBuildEnvVars_CIMDURLAllowlistAbsentWhenEmpty(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.CIMDURLAllowlist = []string{}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "CIMD_URL_ALLOWLIST")
}

func TestBuildEnvVars_DatabaseUrl(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.DatabaseUrl = &pocketidinternalv1alpha1.SensitiveValue{Value: "postgres://localhost/pocket-id"}

	env := buildEnvVars(inst)
	requireEnv(t, env, "DB_CONNECTION_STRING", "postgres://localhost/pocket-id")
}

func TestBuildEnvVars_DatabaseUrlFromSecret(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.DatabaseUrl = &pocketidinternalv1alpha1.SensitiveValue{
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "db-secret"},
				Key:                  "uri",
			},
		},
	}

	env := buildEnvVars(inst)
	requireEnvFromSecret(t, env, "DB_CONNECTION_STRING", "db-secret", "uri")
}

func TestBuildEnvVars_FileBackendFilesystem(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.FileBackend = "filesystem"

	env := buildEnvVars(inst)
	requireEnv(t, env, "FILE_BACKEND", "filesystem")
}

func TestBuildEnvVars_FileBackendDatabase(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.FileBackend = "database"

	env := buildEnvVars(inst)
	requireEnv(t, env, "FILE_BACKEND", "database")
}

func TestBuildEnvVars_FileBackendIgnoredWhenS3Present(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.FileBackend = "s3"
	inst.Spec.S3 = &pocketidinternalv1alpha1.S3Config{
		Bucket:          "my-bucket",
		Region:          "us-east-1",
		AccessKeyID:     pocketidinternalv1alpha1.SensitiveValue{Value: "key"},
		SecretAccessKey: pocketidinternalv1alpha1.SensitiveValue{Value: "secret"},
	}

	env := buildEnvVars(inst)
	// FILE_BACKEND should be set by S3 builder, not the fileBackend builder
	requireEnv(t, env, "FILE_BACKEND", "s3")

	// Verify FILE_BACKEND appears exactly once
	count := 0
	for _, e := range env {
		if e.Name == "FILE_BACKEND" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected FILE_BACKEND to appear once, got %d", count)
	}
}

func TestBuildEnvVars_FileBackendAbsentByDefault(t *testing.T) {
	inst := minimalInstance()
	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "FILE_BACKEND")
}

func TestBuildEnvVars_S3(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.S3 = &pocketidinternalv1alpha1.S3Config{
		Bucket:   "my-bucket",
		Region:   "us-east-1",
		Endpoint: "https://minio.example.com",
		AccessKeyID: pocketidinternalv1alpha1.SensitiveValue{
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "s3-creds"},
					Key:                  "access-key",
				},
			},
		},
		SecretAccessKey: pocketidinternalv1alpha1.SensitiveValue{Value: "my-secret-key"},
		ForcePathStyle:  new(true),
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "FILE_BACKEND", "s3")
	requireEnv(t, env, "S3_BUCKET", "my-bucket")
	requireEnv(t, env, "S3_REGION", "us-east-1")
	requireEnv(t, env, "S3_ENDPOINT", "https://minio.example.com")
	requireEnvFromSecret(t, env, "S3_ACCESS_KEY_ID", "s3-creds", "access-key")
	requireEnv(t, env, "S3_SECRET_ACCESS_KEY", "my-secret-key")
	requireEnv(t, env, "S3_FORCE_PATH_STYLE", "true")
	requireEnvAbsent(t, env, "S3_DISABLE_DEFAULT_INTEGRITY_CHECKS")
}

func TestBuildEnvVars_S3DisableIntegrityChecks(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.S3 = &pocketidinternalv1alpha1.S3Config{
		Bucket:                        "my-bucket",
		Region:                        "us-east-1",
		AccessKeyID:                   pocketidinternalv1alpha1.SensitiveValue{Value: "key"},
		SecretAccessKey:               pocketidinternalv1alpha1.SensitiveValue{Value: "secret"},
		DisableDefaultIntegrityChecks: new(true),
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "S3_DISABLE_DEFAULT_INTEGRITY_CHECKS", "true")
}

func TestBuildEnvVars_S3Absent(t *testing.T) {
	inst := minimalInstance()
	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "FILE_BACKEND")
	requireEnvAbsent(t, env, "S3_BUCKET")
}

func TestBuildEnvVars_SMTP(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.SMTP = &pocketidinternalv1alpha1.SMTPConfig{
		Host: "smtp.example.com",
		Port: 587,
		From: "noreply@example.com",
		User: "smtpuser",
		Password: &pocketidinternalv1alpha1.SensitiveValue{
			Value: "smtp-pass",
		},
		TLS:            "starttls",
		SkipCertVerify: new(true),
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "SMTP_HOST", "smtp.example.com")
	requireEnv(t, env, "SMTP_PORT", "587")
	requireEnv(t, env, "SMTP_FROM", "noreply@example.com")
	requireEnv(t, env, "SMTP_USER", "smtpuser")
	requireEnv(t, env, "SMTP_PASSWORD", "smtp-pass")
	requireEnv(t, env, "SMTP_TLS", "starttls")
	requireEnv(t, env, "SMTP_SKIP_CERT_VERIFY", "true")
}

func TestBuildEnvVars_SMTPMinimal(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.SMTP = &pocketidinternalv1alpha1.SMTPConfig{
		Host: "smtp.example.com",
		Port: 25,
		From: "noreply@example.com",
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "SMTP_ENABLED", "true")
	requireEnvAbsent(t, env, "SMTP_USER")
	requireEnvAbsent(t, env, "SMTP_PASSWORD")
	requireEnvAbsent(t, env, "SMTP_SKIP_CERT_VERIFY")
}

func TestBuildEnvVars_EmailNotifications(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.EmailNotifications = &pocketidinternalv1alpha1.EmailNotificationsConfig{
		LoginCodes:       "optIn",
		VerificationMode: "required",
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "EMAIL_LOGIN_CODES", "optIn")
	requireEnv(t, env, "EMAIL_VERIFICATION", "required")
}

func TestBuildEnvVars_EmailNotificationsAllFalse(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.EmailNotifications = &pocketidinternalv1alpha1.EmailNotificationsConfig{}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "EMAIL_LOGIN_CODES")
	requireEnvAbsent(t, env, "EMAIL_VERIFICATION")
}

func TestBuildEnvVars_LDAP(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.LDAP = &pocketidinternalv1alpha1.LDAPConfig{
		URL:    "ldaps://ldap.example.com",
		BindDN: "cn=admin,dc=example,dc=com",
		BindPassword: pocketidinternalv1alpha1.SensitiveValue{
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "ldap-creds"},
					Key:                  "password",
				},
			},
		},
		Base:                        "dc=example,dc=com",
		SkipCertVerify:              new(true),
		SoftDeleteUsers:             new(true),
		AllowProfilePictureOverride: new(true),
		AdminGroupName:              "admins",
		UserSearchFilter:            "(objectClass=inetOrgPerson)",
		UserGroupSearchFilter:       "(objectClass=groupOfNames)",
		AttributeMapping: &pocketidinternalv1alpha1.LDAPAttributeMappingConfig{
			UserUniqueIdentifier: "entryUUID",
			UserUsername:         "uid",
			UserEmail:            "mail",
			UserFirstName:        "givenName",
			UserLastName:         "sn",
			UserDisplayName:      "displayName",
			UserLanguage:         "preferredLanguage",
			GroupMember:          "member",
			GroupName:            "cn",
		},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "LDAP_ENABLED", "true")
	requireEnv(t, env, "LDAP_URL", "ldaps://ldap.example.com")
	requireEnv(t, env, "LDAP_BIND_DN", "cn=admin,dc=example,dc=com")
	requireEnvFromSecret(t, env, "LDAP_BIND_PASSWORD", "ldap-creds", "password")
	requireEnv(t, env, "LDAP_BASE", "dc=example,dc=com")
	requireEnv(t, env, "LDAP_SKIP_CERT_VERIFY", "true")
	requireEnv(t, env, "LDAP_SOFT_DELETE_USERS", "true")
	requireEnv(t, env, "LDAP_ALLOW_PROFILE_PICTURE_OVERRIDE", "true")
	requireEnv(t, env, "LDAP_ADMIN_GROUP_NAME", "admins")
	requireEnv(t, env, "LDAP_USER_SEARCH_FILTER", "(objectClass=inetOrgPerson)")
	requireEnv(t, env, "LDAP_USER_GROUP_SEARCH_FILTER", "(objectClass=groupOfNames)")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_UNIQUE_IDENTIFIER", "entryUUID")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_USERNAME", "uid")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_EMAIL", "mail")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_FIRST_NAME", "givenName")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_LAST_NAME", "sn")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_DISPLAY_NAME", "displayName")
	requireEnv(t, env, "LDAP_ATTRIBUTE_USER_LANGUAGE", "preferredLanguage")
	requireEnv(t, env, "LDAP_ATTRIBUTE_GROUP_MEMBER", "member")
	requireEnv(t, env, "LDAP_ATTRIBUTE_GROUP_NAME", "cn")
}

func TestBuildEnvVars_Logging(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Logging = &pocketidinternalv1alpha1.LoggingConfig{
		Level:     "debug",
		JSON:      new(true),
		QueryArgs: new(true),
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "LOG_LEVEL", "debug")
	requireEnv(t, env, "LOG_JSON", "true")
	requireEnv(t, env, "LOG_QUERY_ARGS", "true")
}

func TestBuildEnvVars_Tracing(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Tracing = &pocketidinternalv1alpha1.TracingConfig{}

	env := buildEnvVars(inst)
	requireEnv(t, env, "OTEL_TRACES_EXPORTER", "otlp")
	requireEnvAbsent(t, env, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
}

func TestBuildEnvVars_TracingEndpoint(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Tracing = &pocketidinternalv1alpha1.TracingConfig{Endpoint: "http://otel-collector:4318/v1/traces"}

	env := buildEnvVars(inst)
	requireEnv(t, env, "OTEL_TRACES_EXPORTER", "otlp")
	requireEnv(t, env, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://otel-collector:4318/v1/traces")
}

func TestBuildEnvVars_TracingAbsent(t *testing.T) {
	inst := minimalInstance()
	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "OTEL_TRACES_EXPORTER")
}

func TestBuildEnvVars_TLS(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: "pocket-id-tls"},
	}

	env := buildEnvVars(inst)

	// The _FILE variants, not the inline TLS_CERT/TLS_KEY pair: Pocket-ID rejects
	// mixing the two and only watches the file paths for renewals.
	requireEnv(t, env, "TLS_CERT_FILE", "/etc/pocket-id/tls/tls.crt")
	requireEnv(t, env, "TLS_KEY_FILE", "/etc/pocket-id/tls/tls.key")
	requireEnvAbsent(t, env, "TLS_CERT")
	requireEnvAbsent(t, env, "TLS_KEY")
}

func TestBuildEnvVars_TLSUnset(t *testing.T) {
	env := buildEnvVars(minimalInstance())

	requireEnvAbsent(t, env, "TLS_CERT_FILE")
	requireEnvAbsent(t, env, "TLS_KEY_FILE")
}

func TestBuildEnvVars_Metrics(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Metrics = &pocketidinternalv1alpha1.MetricsConfig{
		Enabled: true,
		Port:    9999,
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "OTEL_METRICS_EXPORTER", "prometheus")
	requireEnv(t, env, "OTEL_EXPORTER_PROMETHEUS_HOST", "0.0.0.0")
	requireEnv(t, env, "OTEL_EXPORTER_PROMETHEUS_PORT", "9999")
}

func TestBuildEnvVars_MetricsDefaultPort(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Metrics = &pocketidinternalv1alpha1.MetricsConfig{Enabled: true}

	env := buildEnvVars(inst)
	requireEnv(t, env, "OTEL_EXPORTER_PROMETHEUS_PORT", "9464")
}

func TestBuildEnvVars_MetricsDisabled(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Metrics = &pocketidinternalv1alpha1.MetricsConfig{Enabled: false}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "OTEL_METRICS_EXPORTER")
}

func TestBuildEnvVars_UI(t *testing.T) {
	inst := minimalInstance()
	sessionDuration := int32(1440)
	inst.Spec.UI = &pocketidinternalv1alpha1.UIConfig{
		Appearance:      &apiextensionsv1.JSON{Raw: []byte(`{"primary":"#3b82f6"}`)},
		AppName:         "My SSO",
		SessionDuration: &sessionDuration,
		HomePageURL:     "/dashboard",
		IconLibraryURL:  "disabled",
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "APPEARANCE", `{"primary":"#3b82f6"}`)
	requireEnv(t, env, "APP_NAME", "My SSO")
	requireEnv(t, env, "SESSION_DURATION", "1440")
	requireEnv(t, env, "HOME_PAGE_URL", "/dashboard")
	requireEnv(t, env, "ICON_LIBRARY_URL", "disabled")
}

func TestBuildEnvVars_UIAssets(t *testing.T) {
	inst := minimalInstance()
	type image = pocketidinternalv1alpha1.UIImage
	a := &pocketidinternalv1alpha1.UIAssets{
		LogoLight:             &image{FilePath: "/light.svg"},
		LogoDark:              &image{FilePath: "/dark.svg"},
		EmailLogo:             &image{FilePath: "/email.png"},
		Favicon:               &image{FilePath: "/favicon.ico"},
		SquareLogo:            &image{FilePath: "/square.png"},
		BackgroundImage:       &image{FilePath: "/background.webp"},
		DefaultProfilePicture: &image{FilePath: "/profile.jpg"},
		Font:                  &pocketidinternalv1alpha1.UIFont{FilePath: "/title.woff2"},
	}
	inst.Spec.UI = &pocketidinternalv1alpha1.UIConfig{Assets: a}
	env := buildEnvVars(inst)
	requireEnv(t, env, "LOGO_LIGHT_PATH", "/light.svg")
	requireEnv(t, env, "LOGO_DARK_PATH", "/dark.svg")
	requireEnv(t, env, "EMAIL_LOGO_PATH", "/email.png")
	requireEnv(t, env, "FAVICON_PATH", "/favicon.ico")
	requireEnv(t, env, "SQUARE_LOGO_PATH", "/square.png")
	requireEnv(t, env, "BACKGROUND_IMAGE_PATH", "/background.webp")
	requireEnv(t, env, "DEFAULT_PROFILE_PICTURE_PATH", "/profile.jpg")
	requireEnv(t, env, "FONT_PATH", "/title.woff2")

	a.LogoLight = &image{URL: "https://example.org/light.svg"}
	requireEnvAbsent(t, buildEnvVars(inst), "LOGO_LIGHT_PATH")
}

func TestBuildEnvVars_UIEmpty(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.UI = &pocketidinternalv1alpha1.UIConfig{}

	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "APPEARANCE")
}

func TestBuildEnvVars_UserManagement(t *testing.T) {
	inst := minimalInstance()
	allowEdit := false
	requireEmail := false
	inst.Spec.UserManagement = &pocketidinternalv1alpha1.UserManagementConfig{
		EmailsVerified:            new(true),
		AllowOwnAccountEdit:       &allowEdit,
		RequireUserEmail:          &requireEmail,
		AllowUserSignups:          "withToken",
		SignupDefaultCustomClaims: []pocketidinternalv1alpha1.CustomClaim{{Key: "role", Value: "user"}},
		SignupDefaultUserGroupIDs: []string{"uuid-1", "uuid-2"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "EMAILS_VERIFIED", "true")
	requireEnv(t, env, "ALLOW_OWN_ACCOUNT_EDIT", "false")
	requireEnv(t, env, "REQUIRE_USER_EMAIL", "false")
	requireEnv(t, env, "ALLOW_USER_SIGNUPS", "withToken")
	requireEnv(t, env, "SIGNUP_DEFAULT_CUSTOM_CLAIMS", `[{"key":"role","value":"user"}]`)
	requireEnv(t, env, "SIGNUP_DEFAULT_USER_GROUP_IDS", `["uuid-1","uuid-2"]`)
}

func TestBuildEnvVars_WebAuthn(t *testing.T) {
	inst := minimalInstance()
	allowSynced := false
	inst.Spec.WebAuthn = &pocketidinternalv1alpha1.WebAuthnConfig{
		UserVerification:        "preferred",
		AllowSyncedPasskeys:     &allowSynced,
		AuthenticatorAttachment: "cross-platform",
		Attestation:             "verified",
		FidoMDSURL:              "disabled",
		FidoCMDSURL:             "disabled",
		AllowedFrameAncestors:   []string{"https://a.example.com", "https://b.example.com"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "WEBAUTHN_USER_VERIFICATION", "preferred")
	requireEnv(t, env, "WEBAUTHN_ALLOW_SYNCED_PASSKEYS", "false")
	requireEnv(t, env, "WEBAUTHN_AUTHENTICATOR_ATTACHMENT", "cross-platform")
	requireEnv(t, env, "WEBAUTHN_ATTESTATION", "verified")
	requireEnv(t, env, "FIDO_MDS_URL", "disabled")
	requireEnv(t, env, "FIDO_CMDS_URL", "disabled")
	requireEnv(t, env, "ALLOWED_FRAME_ANCESTORS", "https://a.example.com,https://b.example.com")
}

func TestBuildEnvVars_WebAuthnPartial(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.WebAuthn = &pocketidinternalv1alpha1.WebAuthnConfig{AuthenticatorAttachment: "platform"}

	env := buildEnvVars(inst)
	requireEnv(t, env, "WEBAUTHN_AUTHENTICATOR_ATTACHMENT", "platform")
	requireEnvAbsent(t, env, "WEBAUTHN_USER_VERIFICATION")
	requireEnvAbsent(t, env, "WEBAUTHN_ALLOW_SYNCED_PASSKEYS")
}

func TestBuildEnvVars_WebAuthnAbsent(t *testing.T) {
	env := buildEnvVars(minimalInstance())
	requireEnvAbsent(t, env, "WEBAUTHN_USER_VERIFICATION")
	requireEnvAbsent(t, env, "WEBAUTHN_ALLOW_SYNCED_PASSKEYS")
	requireEnvAbsent(t, env, "WEBAUTHN_AUTHENTICATOR_ATTACHMENT")
}

func TestBuildEnvVars_GeoIP(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.GeoIP = &pocketidinternalv1alpha1.GeoIPConfig{
		MaxmindLicenseKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "my-key"},
		DBPath:            "/data/GeoLite2.mmdb",
		DBURL:             &pocketidinternalv1alpha1.SensitiveValue{Value: "https://custom.example.com/db"},
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "MAXMIND_LICENSE_KEY", "my-key")
	requireEnv(t, env, "GEOLITE_DB_PATH", "/data/GeoLite2.mmdb")
	requireEnv(t, env, "GEOLITE_DB_URL", "https://custom.example.com/db")
}

func TestBuildEnvVars_AuditLogStream(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.AuditLogStream = &pocketidinternalv1alpha1.AuditLogStreamConfig{
		URL: pocketidinternalv1alpha1.SensitiveValue{Value: "https://siem.example.com/ingest"},
		Key: &pocketidinternalv1alpha1.SensitiveValue{ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "siem"}, Key: "token",
		}}},
		AuthHeader: "DD-API-KEY",
		Format:     "json",
	}

	env := buildEnvVars(inst)
	requireEnv(t, env, "AUDIT_LOG_STREAM_URL", "https://siem.example.com/ingest")
	requireEnvFromSecret(t, env, "AUDIT_LOG_STREAM_KEY", "siem", "token")
	requireEnv(t, env, "AUDIT_LOG_STREAM_AUTH_HEADER", "DD-API-KEY")
	requireEnv(t, env, "AUDIT_LOG_STREAM_FORMAT", "json")
}

func TestBuildEnvVars_AuditLogStreamURLOnly(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.AuditLogStream = &pocketidinternalv1alpha1.AuditLogStreamConfig{
		URL: pocketidinternalv1alpha1.SensitiveValue{ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "siem"}, Key: "url",
		}}},
	}

	env := buildEnvVars(inst)
	requireEnvFromSecret(t, env, "AUDIT_LOG_STREAM_URL", "siem", "url")
	requireEnvAbsent(t, env, "AUDIT_LOG_STREAM_KEY")
	requireEnvAbsent(t, env, "AUDIT_LOG_STREAM_AUTH_HEADER")
	requireEnvAbsent(t, env, "AUDIT_LOG_STREAM_FORMAT")
}

func TestBuildEnvVars_AuditLogStreamAbsent(t *testing.T) {
	env := buildEnvVars(minimalInstance())
	requireEnvAbsent(t, env, "AUDIT_LOG_STREAM_URL")
}

func TestBuildEnvVars_StandaloneSettings(t *testing.T) {
	inst := minimalInstance()
	retention := int32(30)
	inst.Spec.AuditLogRetentionDays = &retention
	inst.Spec.AnalyticsDisabled = new(true)
	inst.Spec.VersionCheckDisabled = new(true)
	inst.Spec.InternalAppURL = "http://pocket-id.pocket-id.svc:1411"
	inst.Spec.TrustedPlatform = "CF-Connecting-IP"

	env := buildEnvVars(inst)
	requireEnv(t, env, "AUDIT_LOG_RETENTION_DAYS", "30")
	requireEnv(t, env, "ANALYTICS_DISABLED", "true")
	requireEnv(t, env, "VERSION_CHECK_DISABLED", "true")
	requireEnv(t, env, "INTERNAL_APP_URL", "http://pocket-id.pocket-id.svc:1411")
	requireEnv(t, env, "TRUSTED_PLATFORM", "CF-Connecting-IP")
}

func TestBuildEnvVars_LocalIPv6Ranges(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.LocalIPv6Ranges = []string{"fd00::/8", "fe80::/10"}

	env := buildEnvVars(inst)
	requireEnv(t, env, "LOCAL_IPV6_RANGES", "fd00::/8,fe80::/10")
}

func TestBuildEnvVars_Timezone(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Timezone = "America/New_York"

	env := buildEnvVars(inst)
	requireEnv(t, env, "TZ", "America/New_York")
}

func TestBuildEnvVars_StandaloneSettingsAbsentByDefault(t *testing.T) {
	inst := minimalInstance()
	env := buildEnvVars(inst)
	requireEnvAbsent(t, env, "AUDIT_LOG_RETENTION_DAYS")
	requireEnvAbsent(t, env, "ANALYTICS_DISABLED")
	requireEnvAbsent(t, env, "VERSION_CHECK_DISABLED")
	requireEnvAbsent(t, env, "INTERNAL_APP_URL")
	requireEnvAbsent(t, env, "LOCAL_IPV6_RANGES")
	requireEnvAbsent(t, env, "TZ")
	requireEnvAbsent(t, env, "TRUSTED_PLATFORM")
}

func TestBuildEnvVars_UserEnvOverrides(t *testing.T) {
	inst := minimalInstance()
	inst.Spec.Logging = &pocketidinternalv1alpha1.LoggingConfig{Level: "info"}
	inst.Spec.Replicas = ptr.To(int32(2))
	// User overrides operator-set vars via spec.env
	inst.Spec.Env = []corev1.EnvVar{
		{Name: "LOG_LEVEL", Value: "debug"},
		{Name: "HA_ENABLED", Value: "false"},
		{Name: "CLUSTER_ADDRESS", Value: "10.0.0.1"},
		{Name: "CUSTOM_VAR", Value: "custom-value"},
	}

	env := buildEnvVars(inst)

	requireEnv(t, env, "CUSTOM_VAR", "custom-value")
	// Server-side apply rejects duplicate names, so the user's value must replace the operator's
	for _, want := range inst.Spec.Env {
		count := 0
		for _, e := range env {
			if e.Name == want.Name {
				count++
				if e.Value != want.Value || e.ValueFrom != nil {
					t.Errorf("expected %s=%q from spec.env, got %+v", want.Name, want.Value, e)
				}
			}
		}
		if count != 1 {
			t.Errorf("expected %s exactly once, got %d", want.Name, count)
		}
	}
}

func TestSensitiveValueToEnvVar_PlainValue(t *testing.T) {
	sv := &pocketidinternalv1alpha1.SensitiveValue{Value: "plain-text"}
	e := sensitiveValueToEnvVar("TEST_VAR", sv)
	if e.Name != "TEST_VAR" {
		t.Errorf("name: got %q, want %q", e.Name, "TEST_VAR")
	}
	if e.Value != "plain-text" {
		t.Errorf("value: got %q, want %q", e.Value, "plain-text")
	}
	if e.ValueFrom != nil {
		t.Error("expected ValueFrom to be nil for plain value")
	}
}

func TestSensitiveValueToEnvVar_SecretRef(t *testing.T) {
	sv := &pocketidinternalv1alpha1.SensitiveValue{
		ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: "my-secret"},
				Key:                  "my-key",
			},
		},
	}
	e := sensitiveValueToEnvVar("TEST_VAR", sv)
	if e.Value != "" {
		t.Errorf("expected empty Value when using ValueFrom, got %q", e.Value)
	}
	if e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil {
		t.Fatal("expected secretKeyRef to be set")
	}
	if e.ValueFrom.SecretKeyRef.Name != "my-secret" {
		t.Errorf("secret name: got %q, want %q", e.ValueFrom.SecretKeyRef.Name, "my-secret")
	}
}

// Optional booleans are passed through whenever set, including an explicit false,
// and left unset otherwise so Pocket-ID's own default applies.
func TestBuildEnvVars_OptionalBools(t *testing.T) {
	type spec = pocketidinternalv1alpha1.PocketIDInstanceSpec
	cases := []struct {
		env string
		set func(s *spec, v *bool)
	}{
		{"S3_FORCE_PATH_STYLE", func(s *spec, v *bool) {
			s.S3 = &pocketidinternalv1alpha1.S3Config{ForcePathStyle: v}
		}},
		{"S3_DISABLE_DEFAULT_INTEGRITY_CHECKS", func(s *spec, v *bool) {
			s.S3 = &pocketidinternalv1alpha1.S3Config{DisableDefaultIntegrityChecks: v}
		}},
		{"SMTP_SKIP_CERT_VERIFY", func(s *spec, v *bool) {
			s.SMTP = &pocketidinternalv1alpha1.SMTPConfig{SkipCertVerify: v}
		}},
		{"EMAIL_LOGIN_CODES_FOR_ADMINS", func(s *spec, v *bool) {
			s.EmailNotifications = &pocketidinternalv1alpha1.EmailNotificationsConfig{LoginCodesForAdmins: v}
		}},
		{"LDAP_SKIP_CERT_VERIFY", func(s *spec, v *bool) {
			s.LDAP = &pocketidinternalv1alpha1.LDAPConfig{SkipCertVerify: v}
		}},
		{"LDAP_SOFT_DELETE_USERS", func(s *spec, v *bool) {
			s.LDAP = &pocketidinternalv1alpha1.LDAPConfig{SoftDeleteUsers: v}
		}},
		{"LOG_JSON", func(s *spec, v *bool) {
			s.Logging = &pocketidinternalv1alpha1.LoggingConfig{JSON: v}
		}},
		{"LOG_QUERY_ARGS", func(s *spec, v *bool) {
			s.Logging = &pocketidinternalv1alpha1.LoggingConfig{QueryArgs: v}
		}},
		{"EMAILS_VERIFIED", func(s *spec, v *bool) {
			s.UserManagement = &pocketidinternalv1alpha1.UserManagementConfig{EmailsVerified: v}
		}},
		{"ANALYTICS_DISABLED", func(s *spec, v *bool) { s.AnalyticsDisabled = v }},
		{"VERSION_CHECK_DISABLED", func(s *spec, v *bool) { s.VersionCheckDisabled = v }},
		{"DISABLE_RATE_LIMITING", func(s *spec, v *bool) { s.RateLimitingDisabled = v }},
		{"ALLOW_INSECURE_CALLBACK_URLS", func(s *spec, v *bool) { s.AllowInsecureCallbackURLs = v }},
		{"DEVICE_LOGIN_ENABLED", func(s *spec, v *bool) { s.DeviceLoginEnabled = v }},
		{"UI_CONFIG_DISABLED", func(s *spec, v *bool) { s.UIConfigDisabled = v }},
		{"CLOUDFLARE_LOCATION_HEADERS", func(s *spec, v *bool) {
			s.GeoIP = &pocketidinternalv1alpha1.GeoIPConfig{CloudflareLocationHeaders: v}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			for _, v := range []bool{true, false} {
				inst := minimalInstance()
				tc.set(&inst.Spec, new(v))
				requireEnv(t, buildEnvVars(inst), tc.env, fmt.Sprintf("%t", v))
			}
			inst := minimalInstance()
			tc.set(&inst.Spec, nil)
			requireEnvAbsent(t, buildEnvVars(inst), tc.env)
		})
	}
}
