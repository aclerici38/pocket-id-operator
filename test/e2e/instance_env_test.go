//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// Pocket-ID validates its app-config environment variables while it boots and
// aborts with "invalid environment app configuration" when any value is
// malformed (upstream commit 9e637d5, first released in v2.14.0). Unit tests on
// buildEnvVars only assert what the operator emits, not whether Pocket-ID
// accepts it, so this spec applies an instance that populates every
// env-producing field and requires the real container to come up.
//
// Regression cover for issue #583: SIGNUP_DEFAULT_USER_GROUP_IDS was emitted
// comma-separated instead of as a JSON array, which crash-looped the pod on
// v2.14.0 while every unit test still passed.
const envRejectedMarker = "invalid environment app configuration"

var _ = Describe("PocketIDInstance Maximal Environment", Ordered, func() {
	const maximalInstance = "maximal-env-instance"

	BeforeAll(func() {
		// Every resource names its instance explicitly, so this one existing alongside
		// the shared instance is harmless; it is still cleaned up on failure so the
		// cluster does not accumulate pods across specs.
		cleanupDeferred(func() {
			_ = deleteObjectAndWait("pocketidinstance", maximalInstance, instanceNS, 60*time.Second)
		})

		// kubectl apply defaults to --validate=strict, so a field the CRD does not
		// declare fails here rather than being silently pruned.
		By("applying an instance that populates every env-producing field")
		applyYAML(maximalInstanceYAML(maximalInstance, instanceNS))

		By("waiting for Pocket-ID to accept the environment and become Ready")
		Eventually(func(g Gomega) {
			// Fail immediately rather than burning the full timeout: once
			// Pocket-ID has rejected a variable it exits, and the pod only
			// crash-loops from here.
			if logs := podLogs(pocketIDPodName(maximalInstance), instanceNS); strings.Contains(logs, envRejectedMarker) {
				StopTrying("Pocket-ID rejected the operator's environment").
					Attach("pocket-id logs", logs).
					Now()
			}
			status := getField("pocketidinstance", maximalInstance, instanceNS, ".status.conditions[?(@.type=='Ready')].status")
			g.Expect(status).To(Equal("True"))
		}).Should(Succeed())
	})

	It("should not have logged an app config validation failure", func() {
		logs := podLogs(pocketIDPodName(maximalInstance), instanceNS)
		Expect(logs).NotTo(ContainSubstring(envRejectedMarker))
	})

	It("should not have restarted the container", func() {
		restarts := getField("pod", pocketIDPodName(maximalInstance), instanceNS, ".status.containerStatuses[0].restartCount")
		Expect(restarts).To(Equal("0"), "Pocket-ID restarted, which a rejected environment causes")
	})
})

// pocketIDPodName returns the pod backing the named instance, or "" while it is
// still being created.
func pocketIDPodName(instance string) string {
	return getPodField(instanceNS, "app.kubernetes.io/instance="+instance, ".metadata.name")
}

// maximalInstanceYAML renders an instance that sets every spec field the
// operator turns into an environment variable. External endpoints (SMTP, LDAP,
// the OTLP and audit log collectors) are deliberately unreachable: Pocket-ID validates those
// variables at startup but only dials them lazily, and LDAP sync logs failures
// instead of returning them, so an unroutable host still exercises the
// validation without needing real infrastructure.
func maximalInstanceYAML(name, namespace string) string {
	return fmt.Sprintf(`apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: %[1]s
  namespace: %[2]s
spec:
  image: %[3]s
  appUrl: "http://%[1]s.%[2]s.svc:1411"
  previousAppUrl: "https://old.example.com"
  internalAppUrl: "http://%[1]s.%[2]s.svc:1411"
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  fileBackend: filesystem
  persistence:
    cache:
      path: "/var/cache/pocket-id"
  analyticsDisabled: true
  versionCheckDisabled: true
  rateLimitingDisabled: true
  deviceLoginEnabled: false
  uiConfigDisabled: true
  auditLogRetentionDays: 30
  auditLogStream:
    url:
      value: "https://siem.invalid/ingest"
    key:
      value: "Bearer e2e-siem-key"
    authHeader: "Authorization"
    format: "json"
  localIPv6Ranges:
  - "fd00::/8"
  timezone: "UTC"
  trustedProxies:
    enabled: true
    cidrs:
    - "10.0.0.0/8"
    - "192.168.0.0/16"
  trustedPlatform: "CF-Connecting-IP"
  metrics:
    enabled: true
    port: 9464
  logging:
    level: info
    json: true
    queryArgs: true
  tracing:
    endpoint: "http://otel-collector.observability.svc:4318/v1/traces"
  geoip:
    dbPath: "/tmp/GeoLite2-City.mmdb"
    cloudflareLocationHeaders: true
  ui:
    appearance:
      layout: "classic"
      primary: "#3b82f6"
      radius: 0.5
      surfaces:
        dark:
          background: "#000000"
    appName: "E2E Maximal"
    sessionDuration: 60
    homePageUrl: "/settings/account"
    iconLibraryUrl: "disabled"
  userManagement:
    emailsVerified: true
    allowOwnAccountEdit: false
    requireUserEmail: false
    allowUserSignups: "withToken"
    signupDefaultCustomClaims:
    - key: department
      value: platform
    signupDefaultUserGroupIds:
    - "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    - "3f2504e0-4f89-11d3-9a0c-0305e82c3302"
  webauthn:
    userVerification: "preferred"
    allowSyncedPasskeys: false
    authenticatorAttachment: "cross-platform"
    attestation: "verified"
    fidoMdsUrl: "disabled"
    fidoCmdsUrl: "disabled"
    allowedFrameAncestors: ["https://dashboard.example.com", "http://portal.example.com:8080"]
  smtp:
    host: "smtp.invalid"
    port: 587
    from: "noreply@example.com"
    user: "pocket-id"
    password:
      value: "smtp-password"
    tls: "starttls"
    skipCertVerify: true
  emailNotifications:
    loginCodes: "optIn"
    loginCodesForAdmins: true
    verificationMode: "optional"
  ldap:
    url: "ldap://ldap.invalid:389"
    bindDN: "cn=admin,dc=example,dc=com"
    bindPassword:
      value: "ldap-password"
    base: "dc=example,dc=com"
    skipCertVerify: true
    softDeleteUsers: true
    allowProfilePictureOverride: true
    adminGroupName: "pocket-id-admins"
    userSearchFilter: "(objectClass=person)"
    userGroupSearchFilter: "(objectClass=groupOfNames)"
    attributeMapping:
      userUniqueIdentifier: "uuid"
      userUsername: "uid"
      userEmail: "mail"
      userFirstName: "givenName"
      userLastName: "sn"
      userDisplayName: "displayName"
      userProfilePicture: "jpegPhoto"
      userLanguage: "preferredLanguage"
      groupMember: "member"
      groupUniqueIdentifier: "uuid"
      groupName: "cn"
  cimdUrlAllowlist:
  - "%[4]s"
  allowInsecureCallbackUrls: true
  enabledFeatures: ["scim", "apiKeys"]
  outboundAllowedHosts:
    clientLogo: ["logos.example.com", "*.cdn.example.com"]
    clientMetadata: ["10.0.0.0/8"]
    scim: ["none"]
    backchannelLogout: ["private", "loopback"]
    federatedJwks: ["kubernetes.default.svc"]
    ldapPicture: ["192.168.1.10"]
`, name, namespace, pocketIDImage(), cimdMetadataURL)
}
