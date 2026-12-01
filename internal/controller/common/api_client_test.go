package common

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

func newSecretScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("add corev1 to scheme: %v", err)
	}
	return scheme
}

func fakeReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	return fake.NewClientBuilder().WithScheme(newSecretScheme(t)).WithObjects(objs...).Build()
}

func externalInstance(secretName, secretKey string) *pocketidinternalv1alpha1.PocketIDInstance {
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "external-instance"
	inst.Namespace = "pocket-id"
	inst.Spec.External = &pocketidinternalv1alpha1.ExternalInstanceConfig{
		URL: "https://auth.example.com",
		APIKeySecretRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: secretName},
			Key:                  secretKey,
		},
	}
	return inst
}

func apiKeySecret(namespace, name, key, value string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Data:       map[string][]byte{key: []byte(value)},
	}
}

// --- getExternalSecret ---

func TestGetExternalAPIKey_Success(t *testing.T) {
	ctx := context.Background()
	secret := apiKeySecret("pocket-id", "admin-token", "token", "super-secret-key")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "token")

	key, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key != "super-secret-key" {
		t.Errorf("api key: got %q, want %q", key, "super-secret-key")
	}
}

func TestGetExternalAPIKey_CustomKeyName(t *testing.T) {
	ctx := context.Background()
	// The Secret stores the token under a non-default key; the ref must honor it.
	secret := apiKeySecret("pocket-id", "admin-token", "api-key", "value-under-custom-key")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "api-key")

	key, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key != "value-under-custom-key" {
		t.Errorf("api key: got %q, want %q", key, "value-under-custom-key")
	}
}

func TestGetExternalAPIKey_NilReader(t *testing.T) {
	ctx := context.Background()
	inst := externalInstance("admin-token", "token")

	_, err := getExternalSecret(ctx, nil, inst, *inst.Spec.External.APIKeySecretRef)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

func TestGetExternalAPIKey_SecretNotFound(t *testing.T) {
	ctx := context.Background()
	reader := fakeReader(t) // no secrets
	inst := externalInstance("missing-secret", "token")

	_, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

func TestGetExternalAPIKey_KeyMissingInSecret(t *testing.T) {
	ctx := context.Background()
	// Secret exists but does not contain the referenced key.
	secret := apiKeySecret("pocket-id", "admin-token", "some-other-key", "value")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "token")

	_, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

func TestGetExternalAPIKey_EmptyValue(t *testing.T) {
	ctx := context.Background()
	// Key is present but holds an empty value, which must be rejected.
	secret := apiKeySecret("pocket-id", "admin-token", "token", "")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "token")

	_, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

func TestGetExternalAPIKey_ReadsFromInstanceNamespace(t *testing.T) {
	ctx := context.Background()
	// Secret lives in the instance's namespace; a same-named secret elsewhere must not be used.
	wrong := apiKeySecret("other-ns", "admin-token", "token", "wrong-namespace-value")
	right := apiKeySecret("pocket-id", "admin-token", "token", "correct-value")
	reader := fakeReader(t, wrong, right)
	inst := externalInstance("admin-token", "token")

	key, err := getExternalSecret(ctx, reader, inst, *inst.Spec.External.APIKeySecretRef)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if key != "correct-value" {
		t.Errorf("api key: got %q, want %q", key, "correct-value")
	}
}

// --- resolveAPIClientCredentials ---

func TestResolveAPIClientCredentials_External(t *testing.T) {
	ctx := context.Background()
	secret := apiKeySecret("pocket-id", "admin-token", "token", "ext-key")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "token")

	url, key, err := resolveAPIClientCredentials(ctx, nil, reader, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if url != "https://auth.example.com" {
		t.Errorf("url: got %q, want %q", url, "https://auth.example.com")
	}
	if key != "ext-key" {
		t.Errorf("key: got %q, want %q", key, "ext-key")
	}
}

func TestResolveAPIClientCredentials_ExternalAPIURL(t *testing.T) {
	ctx := context.Background()
	reader := fakeReader(t, apiKeySecret("pocket-id", "admin-token", "token", "ext-key"))
	inst := externalInstance("admin-token", "token")
	inst.Spec.External.APIURL = "https://pocket-id.pocket-id.svc:1411"

	url, _, err := resolveAPIClientCredentials(ctx, nil, reader, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := "https://pocket-id.pocket-id.svc:1411"; url != want {
		t.Errorf("url: got %q, want %q", url, want)
	}
}

func TestResolveAPIClientCredentials_ExternalPropagatesSecretError(t *testing.T) {
	ctx := context.Background()
	reader := fakeReader(t) // secret absent
	inst := externalInstance("admin-token", "token")

	_, _, err := resolveAPIClientCredentials(ctx, nil, reader, inst)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

func TestResolveAPIClientCredentials_Deployed(t *testing.T) {
	ctx := context.Background()
	// Deployed (non-external) instances resolve to the in-cluster service URL and
	// the operator-managed static API key secret.
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "deployed"
	inst.Namespace = "pocket-id"
	secret := apiKeySecret("pocket-id", StaticAPIKeySecretName("deployed"), "token", "static-key")
	reader := fakeReader(t, secret)

	url, key, err := resolveAPIClientCredentials(ctx, nil, reader, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := "http://deployed.pocket-id.svc:1411"; url != want {
		t.Errorf("url: got %q, want %q", url, want)
	}
	if key != "static-key" {
		t.Errorf("key: got %q, want %q", key, "static-key")
	}
}

func TestResolveAPIClientCredentials_DeployedMissingStaticSecret(t *testing.T) {
	ctx := context.Background()
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "deployed"
	inst.Namespace = "pocket-id"
	reader := fakeReader(t) // no static api key secret

	_, _, err := resolveAPIClientCredentials(ctx, nil, reader, inst)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

// --- GetAPIClient ---

func TestGetAPIClient_ExternalSuccess(t *testing.T) {
	ctx := context.Background()
	secret := apiKeySecret("pocket-id", "admin-token", "token", "ext-key")
	reader := fakeReader(t, secret)
	inst := externalInstance("admin-token", "token")

	apiClient, err := GetAPIClient(ctx, nil, reader, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if apiClient == nil {
		t.Fatal("expected a non-nil API client")
	}
}

func TestGetAPIClient_ExternalPropagatesError(t *testing.T) {
	ctx := context.Background()
	reader := fakeReader(t) // secret missing -> credential resolution fails
	inst := externalInstance("admin-token", "token")

	_, err := GetAPIClient(ctx, nil, reader, inst)
	if !errors.Is(err, ErrAPIClientNotReady) {
		t.Fatalf("expected ErrAPIClientNotReady, got %v", err)
	}
}

// --- InternalServiceURL / internalTLSConfig ---

// tlsInstance is a managed instance that terminates TLS itself.
func tlsInstance(secretName string) *pocketidinternalv1alpha1.PocketIDInstance {
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "deployed"
	inst.Namespace = "pocket-id"
	inst.Spec.AppURL = "https://id.example.com"
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: secretName},
	}
	return inst
}

func TestInternalServiceURL_SchemeFollowsTLS(t *testing.T) {
	plain := &pocketidinternalv1alpha1.PocketIDInstance{}
	plain.Name = "deployed"
	plain.Namespace = "pocket-id"

	if want := "http://deployed.pocket-id.svc:1411"; InternalServiceURL(plain) != want {
		t.Errorf("without tls: got %q, want %q", InternalServiceURL(plain), want)
	}
	if want := "https://deployed.pocket-id.svc:1411"; InternalServiceURL(tlsInstance("tls")) != want {
		t.Errorf("with tls: got %q, want %q", InternalServiceURL(tlsInstance("tls")), want)
	}
}

func TestInternalTLSConfig_NilWithoutTLS(t *testing.T) {
	if cfg := internalTLSConfig(&pocketidinternalv1alpha1.PocketIDInstance{}); cfg != nil {
		t.Errorf("expected nil config without spec.tls, got %+v", cfg)
	}
}

func TestInternalTLSConfig_NilForExternal(t *testing.T) {
	// An adopted instance is dialed at its own public URL, where the certificate does
	// match the name being dialed, so the default verifying transport applies.
	inst := externalInstance("admin-token", "token")
	inst.Spec.TLS = &pocketidinternalv1alpha1.TLSConfig{
		SecretRef: corev1.LocalObjectReference{Name: "tls"},
	}

	if cfg := internalTLSConfig(inst); cfg != nil {
		t.Errorf("expected nil config for external instances, got %+v", cfg)
	}
}

func TestInternalTLSConfig_SkipsVerificationForManagedInstance(t *testing.T) {
	// The certificate is issued for the instance's own hostname, not the Service DNS
	// name the operator dials, so the in-cluster hop cannot verify the peer.
	cfg := internalTLSConfig(tlsInstance("pocket-id-tls"))

	if cfg == nil {
		t.Fatal("expected a TLS config for a managed instance with spec.tls")
	}
	if !cfg.InsecureSkipVerify {
		t.Error("expected peer verification to be skipped on the in-cluster hop")
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		t.Errorf("minVersion: got %d, want at least TLS 1.2", cfg.MinVersion)
	}
}

// --- GetStaticAPIKeySecret ---

func deployedInstance() *pocketidinternalv1alpha1.PocketIDInstance {
	inst := &pocketidinternalv1alpha1.PocketIDInstance{}
	inst.Name = "deployed"
	inst.Namespace = "pocket-id"
	return inst
}

func TestGetStaticAPIKeySecret_PrefersCache(t *testing.T) {
	inst := deployedInstance()
	cached := fakeReader(t, apiKeySecret("pocket-id", StaticAPIKeySecretName("deployed"), "token", "cached-key"))
	live := fakeReader(t, apiKeySecret("pocket-id", StaticAPIKeySecretName("deployed"), "token", "live-key"))

	secret, err := GetStaticAPIKeySecret(context.Background(), cached, live, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := string(secret.Data["token"]); got != "cached-key" {
		t.Errorf("token: got %q, want %q", got, "cached-key")
	}
}

func TestGetStaticAPIKeySecret_FallsBackOnCacheMiss(t *testing.T) {
	// The cache misses a Secret it was just told about, or one whose managed-by label was removed.
	inst := deployedInstance()
	live := fakeReader(t, apiKeySecret("pocket-id", StaticAPIKeySecretName("deployed"), "token", "live-key"))

	secret, err := GetStaticAPIKeySecret(context.Background(), fakeReader(t), live, inst)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := string(secret.Data["token"]); got != "live-key" {
		t.Errorf("token: got %q, want %q", got, "live-key")
	}
}

func TestGetStaticAPIKeySecret_NotFoundEverywhere(t *testing.T) {
	_, err := GetStaticAPIKeySecret(context.Background(), fakeReader(t), fakeReader(t), deployedInstance())
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected NotFound, got %v", err)
	}
}

// --- externalCredentials ---

func TestResolveAPIClientAuth_RotatedSecretReplacesCredentials(t *testing.T) {
	ctx := context.Background()
	inst := externalInstance("", "")
	inst.Name = "rotating-credentials"
	inst.Spec.External.APIKeySecretRef = nil
	inst.Spec.External.ClientCredentials = &pocketidinternalv1alpha1.ExternalClientCredentials{
		ClientID: pocketidinternalv1alpha1.StringValue{Value: "rotating-client"},
		ClientSecretRef: corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "client-secret"},
			Key:                  "secret",
		},
	}
	key := credentialsKey{inst.Spec.External.URL, "rotating-client"}
	t.Cleanup(func() { externalCredentials.Delete(key) })

	resolve := func(secret string) *cachedCredentials {
		t.Helper()
		reader := fakeReader(t, apiKeySecret("pocket-id", "client-secret", "secret", secret))
		if _, _, _, err := resolveAPIClientAuth(ctx, nil, reader, inst); err != nil {
			t.Fatalf("resolveAPIClientAuth: %v", err)
		}
		entry, ok := externalCredentials.Load(key)
		if !ok {
			t.Fatal("expected cached credentials")
		}
		return entry.(*cachedCredentials)
	}

	first := resolve("old-secret")
	if again := resolve("old-secret"); again != first {
		t.Error("expected the same secret to reuse its credentials")
	}
	rotated := resolve("new-secret")
	if rotated == first || rotated.secret != "new-secret" {
		t.Errorf("expected a rotated secret to replace its credentials, got secret %q", rotated.secret)
	}
}
