package oidcclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"path"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

const testNamespace = "default"

// The spec maps onto the PATCH body field for field, and onto the create body with its client ID.
func TestOIDCClientPatch_MapsSpec(t *testing.T) {
	oidc := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "fallback-name"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			ClientID:                            "client-id",
			Notes:                               "a test client",
			CallbackURLs:                        []string{"https://example.com/callback"},
			LogoutCallbackURLs:                  []string{"https://example.com/logout"},
			BackchannelLogoutURL:                "https://example.com/backchannel",
			LaunchURL:                           "https://example.com",
			IsPublic:                            true,
			PKCEEnabled:                         true,
			RequiresReauthentication:            true,
			RequiresPushedAuthorizationRequests: true,
			SkipConsent:                         true,
			DeviceCodeEnabled:                   new(false),
			AccessTokenDurationMinutes:          15,
			RefreshTokenDurationMinutes:         1440,
			FederatedIdentities: []pocketidinternalv1alpha1.OIDCClientFederatedIdentity{{
				Issuer:           "https://issuer.example.com",
				Subject:          "subject",
				Audience:         "audience",
				JWKS:             "https://issuer.example.com/jwks",
				ReplayProtection: true,
			}},
		},
	}
	identities, err := (&Reconciler{}).federatedIdentities(context.Background(), oidc)
	if err != nil {
		t.Fatalf("federatedIdentities: %v", err)
	}
	patch := oidcClientPatch(oidc, true, identities)

	want := `{"accessTokenDurationMinutes":15,"backchannelLogoutURL":"https://example.com/backchannel",` +
		`"callbackURLs":["https://example.com/callback"],"credentials":{"federatedIdentities":[{"audience":"audience",` +
		`"issuer":"https://issuer.example.com","jwks":"https://issuer.example.com/jwks","publicKeys":null,` +
		`"replayProtection":true,"subject":"subject"}]},"deviceCodeEnabled":false,"isGroupRestricted":true,"isPublic":true,` +
		`"launchURL":"https://example.com","logoutCallbackURLs":["https://example.com/logout"],"name":"fallback-name",` +
		`"notes":"a test client","pkceEnabled":true,"refreshTokenDurationMinutes":1440,` +
		`"requiresPushedAuthorizationRequests":true,"requiresReauthentication":true,"skipConsent":true}`
	if got, _ := json.Marshal(patch); string(got) != want {
		t.Errorf("patch:\n got %s\nwant %s", got, want)
	}

	create := oidcClientCreate(oidc, patch)
	if create.ID == nil || *create.ID != "client-id" || create.Name != "fallback-name" || !*create.IsGroupRestricted {
		t.Errorf("create body = %+v", create)
	}
	oidc.Spec.ClientID = ""
	if create := oidcClientCreate(oidc, patch); create.ID != nil {
		t.Errorf("expected Pocket-ID to generate the ID, got %q", *create.ID)
	}
}

func TestOidcClientName_DefaultsToMetadataName(t *testing.T) {
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "k8s-name"},
	}
	if got := oidcClientName(oidcClient); got != "k8s-name" {
		t.Errorf("expected metadata.name %q, got %q", "k8s-name", got)
	}
}

func TestOidcClientName_UsesSpecName(t *testing.T) {
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "k8s-name"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Name: "display-name",
		},
	}
	if got := oidcClientName(oidcClient); got != "display-name" {
		t.Errorf("expected spec.name %q, got %q", "display-name", got)
	}
}

func TestGetSecretName_Default(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
	}
	name := reconciler.GetSecretName(oidcClient)
	if name != "my-client-oidc-credentials" {
		t.Errorf("expected %q, got %q", "my-client-oidc-credentials", name)
	}
}

func TestGetSecretName_Custom(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Name: "custom-secret",
			},
		},
	}
	name := reconciler.GetSecretName(oidcClient)
	if name != "custom-secret" {
		t.Errorf("expected %q, got %q", "custom-secret", name)
	}
}

func TestGetSecretName_EmptyCustom(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Name: "",
			},
		},
	}
	name := reconciler.GetSecretName(oidcClient)
	if name != "my-client-oidc-credentials" {
		t.Errorf("expected %q, got %q", "my-client-oidc-credentials", name)
	}
}

func TestGetSecretKeys_Defaults(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
	}
	keys := reconciler.GetSecretKeys(oidcClient)
	if keys.ClientID != "client_id" {
		t.Errorf("expected ClientID %q, got %q", "client_id", keys.ClientID)
	}
	if keys.ClientSecret != "client_secret" {
		t.Errorf("expected ClientSecret %q, got %q", "client_secret", keys.ClientSecret)
	}
	if keys.IssuerURL != "issuer_url" {
		t.Errorf("expected IssuerURL %q, got %q", "issuer_url", keys.IssuerURL)
	}
	if keys.CallbackURLs != "callback_urls" {
		t.Errorf("expected CallbackURLs %q, got %q", "callback_urls", keys.CallbackURLs)
	}
	if keys.LogoutCallbackURLs != "logout_callback_urls" {
		t.Errorf("expected LogoutCallbackURLs %q, got %q", "logout_callback_urls", keys.LogoutCallbackURLs)
	}
	if keys.Resource != "resource" {
		t.Errorf("expected Resource %q, got %q", "resource", keys.Resource)
	}
	if keys.Scopes != "scopes" {
		t.Errorf("expected Scopes %q, got %q", "scopes", keys.Scopes)
	}
}

func TestGetSecretKeys_Custom(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Keys: &pocketidinternalv1alpha1.OIDCClientSecretKeys{
					ClientID:           "custom_client_id",
					ClientSecret:       "custom_client_secret",
					IssuerURL:          "custom_issuer",
					CallbackURLs:       "custom_callbacks",
					LogoutCallbackURLs: "custom_logout",
					Resource:           "custom_resource",
					Scopes:             "custom_scopes",
				},
			},
		},
	}
	keys := reconciler.GetSecretKeys(oidcClient)
	if keys.ClientID != "custom_client_id" {
		t.Errorf("expected ClientID %q, got %q", "custom_client_id", keys.ClientID)
	}
	if keys.ClientSecret != "custom_client_secret" {
		t.Errorf("expected ClientSecret %q, got %q", "custom_client_secret", keys.ClientSecret)
	}
	if keys.IssuerURL != "custom_issuer" {
		t.Errorf("expected IssuerURL %q, got %q", "custom_issuer", keys.IssuerURL)
	}
	if keys.CallbackURLs != "custom_callbacks" {
		t.Errorf("expected CallbackURLs %q, got %q", "custom_callbacks", keys.CallbackURLs)
	}
	if keys.LogoutCallbackURLs != "custom_logout" {
		t.Errorf("expected LogoutCallbackURLs %q, got %q", "custom_logout", keys.LogoutCallbackURLs)
	}
	if keys.Resource != "custom_resource" {
		t.Errorf("expected Resource %q, got %q", "custom_resource", keys.Resource)
	}
	if keys.Scopes != "custom_scopes" {
		t.Errorf("expected Scopes %q, got %q", "custom_scopes", keys.Scopes)
	}
}

func TestGetSecretAdditionalLabels(t *testing.T) {
	reconciler := &Reconciler{}

	testLabels := map[string]string{"label-1": "value1", "label-2": "value2"}

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				AdditionalLabels: testLabels,
			},
		},
	}

	labels := reconciler.GetSecretLabels(oidcClient)

	if _, exists := labels["label-1"]; !exists {
		t.Errorf("expected label %q to exist", "label-1")
	} else {
		if labels["label-1"] != "value1" {
			t.Errorf("expected label %q to have value %q", "label-1", "value1")
		}
	}

	if _, exists := labels["label-2"]; !exists {
		t.Errorf("expected label %q to exist", "label-2")
	} else {
		if labels["label-2"] != "value2" {
			t.Errorf("expected label %q to have value %q", "label-2", "value2")
		}
	}
}

func TestGetSecretAnnotations(t *testing.T) {
	reconciler := &Reconciler{}

	testAnnotations := map[string]string{
		"reflector.v1.k8s.emberstack.com/reflection-allowed":            "true",
		"reflector.v1.k8s.emberstack.com/reflection-allowed-namespaces": "vikunja",
	}

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "my-client"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				AdditionalAnnotations: testAnnotations,
			},
		},
	}

	annotations := reconciler.GetSecretAnnotations(oidcClient)
	if len(annotations) != len(testAnnotations) {
		t.Fatalf("expected %d annotations, got %d", len(testAnnotations), len(annotations))
	}
	for k, want := range testAnnotations {
		if got := annotations[k]; got != want {
			t.Errorf("expected annotation %q to have value %q, got %q", k, want, got)
		}
	}
}

func TestGetSecretAnnotations_NilWhenUnset(t *testing.T) {
	reconciler := &Reconciler{}

	if got := reconciler.GetSecretAnnotations(&pocketidinternalv1alpha1.PocketIDOIDCClient{}); got != nil {
		t.Errorf("expected nil annotations when secret is unset, got %v", got)
	}

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{},
		},
	}
	if got := reconciler.GetSecretAnnotations(oidcClient); got != nil {
		t.Errorf("expected nil annotations when additionalAnnotations is unset, got %v", got)
	}
}

func TestReconcileSecretAnnotations(t *testing.T) {
	tests := []struct {
		name     string
		existing map[string]string
		desired  map[string]string
		want     map[string]string
	}{
		{
			name:    "sets desired annotations",
			desired: map[string]string{"a": "1", "b": "2"},
			want:    map[string]string{"a": "1", "b": "2"},
		},
		{
			name:     "drops annotations removed from spec",
			existing: map[string]string{"a": "1", "stale": "x"},
			desired:  map[string]string{"a": "1"},
			want:     map[string]string{"a": "1"},
		},
		{
			name:     "preserves operator-managed annotations",
			existing: map[string]string{lastRotatedAtAnnotation: "t1", "stale": "x"},
			desired:  map[string]string{"a": "1"},
			want:     map[string]string{"a": "1", lastRotatedAtAnnotation: "t1"},
		},
		{
			name:     "operator-managed annotations cannot be overridden",
			existing: map[string]string{lastRotatedAtAnnotation: "t1"},
			desired:  map[string]string{lastRotatedAtAnnotation: "spoof", "a": "1"},
			want:     map[string]string{"a": "1", lastRotatedAtAnnotation: "t1"},
		},
		{
			name:     "clears annotations when nothing desired or managed",
			existing: map[string]string{"stale": "x"},
			desired:  nil,
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: tt.existing}}
			reconcileSecretAnnotations(secret, tt.desired)

			if tt.want == nil {
				if secret.Annotations != nil {
					t.Errorf("expected nil annotations, got %v", secret.Annotations)
				}
				return
			}
			if !reflect.DeepEqual(secret.Annotations, tt.want) {
				t.Errorf("expected annotations %v, got %v", tt.want, secret.Annotations)
			}
		})
	}
}

// TestReconcileSecretAnnotations_OperatorAnnotationsImmutable is an exhaustive guarantee that no
// user-supplied annotation can ever add, edit, or remove an operator-managed annotation. It drives
// every operator-managed key through both states (present with a sentinel / absent) against a
// hostile desired set that tries to spoof, blank, and collide with every managed key at once. The
// invariant asserted for each key is absolute: the output value must equal exactly what existed
// before (or stay absent), never what the user asked for. Iterating operatorManagedSecretAnnotations
// means any key added to that set in the future is covered automatically.
func TestReconcileSecretAnnotations_OperatorAnnotationsImmutable(t *testing.T) {
	const sentinel = "operator-owned-value"

	// hostileDesired tries every trick a user could pull: spoofed managed keys with various
	// payloads, plus benign user keys that must always pass through untouched.
	hostileValues := []string{"HACKED", "", sentinel + "-tampered", "true"}

	for managedKey := range operatorManagedSecretAnnotations {
		for _, present := range []bool{true, false} {
			for _, hostileVal := range hostileValues {
				name := fmt.Sprintf("%s/present=%v/val=%q", managedKey, present, hostileVal)
				t.Run(name, func(t *testing.T) {
					existing := map[string]string{}
					if present {
						existing[managedKey] = sentinel
					}
					// Spoof every managed key, not just the one under test, and add user keys.
					desired := map[string]string{"user-a": "1", "user-b": "2"}
					for k := range operatorManagedSecretAnnotations {
						desired[k] = hostileVal
					}

					secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: existing}}
					reconcileSecretAnnotations(secret, desired)

					// The managed key is exactly as it was before — never the user's value.
					got, ok := secret.Annotations[managedKey]
					if present {
						if !ok || got != sentinel {
							t.Fatalf("operator key %q was altered: got %q (present=%v), want %q", managedKey, got, ok, sentinel)
						}
					} else if ok {
						t.Fatalf("operator key %q was created from user input: got %q, want absent", managedKey, got)
					}

					// User keys always pass through verbatim.
					if secret.Annotations["user-a"] != "1" || secret.Annotations["user-b"] != "2" {
						t.Errorf("user annotations must pass through, got %v", secret.Annotations)
					}
				})
			}
		}
	}
}

// TestReconcileSecret_UserAnnotationLifecycleNeverAltersManaged is the end-to-end proof, driven
// through the full ReconcileSecret path, that operator-managed annotations survive the entire
// user-annotation lifecycle: adding, editing, and removing user annotations — while the user
// simultaneously tries to spoof the managed keys on every reconcile. The pre-seeded rotation
// timestamps (the interval anchor and the instance-aggregate anchor) must emerge byte-for-byte
// identical after every phase, or scheduled rotation would silently break. A nil apiClient ensures
// the not-due path never attempts a rotation.
func TestReconcileSecret_UserAnnotationLifecycleNeverAltersManaged(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	// Last rotation 1h ago against a 24h interval → not due, so no rotation occurs.
	origRotatedAt := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)
	origScheduledAt := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "lifecycle-client", Namespace: testNamespace, UID: "lifecycle-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "lifecycle-id"},
	}

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "lifecycle-client-oidc-credentials",
			Namespace: testNamespace,
			Annotations: map[string]string{
				lastRotatedAtAnnotation:           origRotatedAt,
				lastScheduledRotationAtAnnotation: origScheduledAt,
			},
		},
		Data: map[string][]byte{
			"client_id":     []byte("lifecycle-id"),
			"client_secret": []byte("old-secret"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}

	// spoofManaged returns a user annotation set that always tries to hijack the managed keys.
	spoofManaged := func(userAnnotations map[string]string) map[string]string {
		out := map[string]string{}
		maps.Copy(out, userAnnotations)
		for k := range operatorManagedSecretAnnotations {
			out[k] = "USER-HIJACK-ATTEMPT"
		}
		return out
	}

	// runPhase mutates the user annotations, reconciles, and asserts the managed anchors are intact
	// and the user annotations match exactly what the user set (minus any managed-key spoof).
	runPhase := func(phase string, userAnnotations map[string]string) {
		t.Helper()

		oidcClient.Spec.Secret.AdditionalAnnotations = spoofManaged(userAnnotations)
		if err := fakeClient.Update(ctx, oidcClient); err != nil {
			t.Fatalf("[%s] update client: %v", phase, err)
		}
		if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, observedSecretFor("old-secret"), ""); err != nil {
			t.Fatalf("[%s] ReconcileSecret: %v", phase, err)
		}

		got := &corev1.Secret{}
		if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, got); err != nil {
			t.Fatalf("[%s] get secret: %v", phase, err)
		}

		// Managed anchors are byte-for-byte identical to the originals.
		if v := got.Annotations[lastRotatedAtAnnotation]; v != origRotatedAt {
			t.Errorf("[%s] lastRotatedAtAnnotation altered: got %q, want %q", phase, v, origRotatedAt)
		}
		if v := got.Annotations[lastScheduledRotationAtAnnotation]; v != origScheduledAt {
			t.Errorf("[%s] lastScheduledRotationAtAnnotation altered: got %q, want %q", phase, v, origScheduledAt)
		}
		// The client secret must not have rotated on the not-due path.
		if v := string(got.Data["client_secret"]); v != "old-secret" {
			t.Errorf("[%s] client_secret unexpectedly changed: got %q", phase, v)
		}
		// Exactly the user's annotations are present; managed keys never carry the spoofed value.
		for k, want := range userAnnotations {
			if v := got.Annotations[k]; v != want {
				t.Errorf("[%s] user annotation %q: got %q, want %q", phase, k, v, want)
			}
		}
	}

	// Add: introduce user annotations for the first time.
	runPhase("add", map[string]string{
		"reflector.v1.k8s.emberstack.com/reflection-allowed": "true",
		"team": "platform",
	})
	// Edit: change values and add a key.
	runPhase("edit", map[string]string{
		"reflector.v1.k8s.emberstack.com/reflection-allowed": "false",
		"team":  "security",
		"added": "yes",
	})
	// Remove: drop back to a single user annotation; the removed ones must be gone.
	runPhase("remove", map[string]string{"team": "security"})

	// Clear: remove all user annotations. The managed anchors must still survive on their own.
	oidcClient.Spec.Secret.AdditionalAnnotations = nil
	if err := fakeClient.Update(ctx, oidcClient); err != nil {
		t.Fatalf("[clear] update client: %v", err)
	}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, observedSecretFor("old-secret"), ""); err != nil {
		t.Fatalf("[clear] ReconcileSecret: %v", err)
	}
	got := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, got); err != nil {
		t.Fatalf("[clear] get secret: %v", err)
	}
	if v := got.Annotations[lastRotatedAtAnnotation]; v != origRotatedAt {
		t.Errorf("[clear] lastRotatedAtAnnotation altered: got %q, want %q", v, origRotatedAt)
	}
	if v := got.Annotations[lastScheduledRotationAtAnnotation]; v != origScheduledAt {
		t.Errorf("[clear] lastScheduledRotationAtAnnotation altered: got %q, want %q", v, origScheduledAt)
	}
	if _, ok := got.Annotations["team"]; ok {
		t.Error("[clear] user annotation must be removed once cleared from spec")
	}
}

func TestGetSecretKeys_PartialCustom(t *testing.T) {
	reconciler := &Reconciler{}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name: "my-client",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Keys: &pocketidinternalv1alpha1.OIDCClientSecretKeys{
					ClientID: "custom_client_id",
				},
			},
		},
	}
	keys := reconciler.GetSecretKeys(oidcClient)
	if keys.ClientID != "custom_client_id" {
		t.Errorf("expected ClientID %q, got %q", "custom_client_id", keys.ClientID)
	}
	if keys.ClientSecret != "client_secret" {
		t.Errorf("expected ClientSecret %q, got %q", "client_secret", keys.ClientSecret)
	}
	if keys.IssuerURL != "issuer_url" {
		t.Errorf("expected IssuerURL %q, got %q", "issuer_url", keys.IssuerURL)
	}
	if keys.Resource != "resource" {
		t.Errorf("expected Resource %q, got %q", "resource", keys.Resource)
	}
	if keys.Scopes != "scopes" {
		t.Errorf("expected Scopes %q, got %q", "scopes", keys.Scopes)
	}
}

func TestReconcileSecret_DeleteWhenDisabled(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	enabled := false
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-disabled-secret",
			Namespace: testNamespace,
			UID:       "client-uid",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Enabled: &enabled,
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
			ClientID: "client-123",
		},
	}

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-disabled-secret-oidc-credentials",
			OwnerReferences: []metav1.OwnerReference{{UID: oidcClient.UID, Controller: new(true)}},
			Namespace:       testNamespace,
			// The operator stamps this label on every secret it creates; a
			// secret it manages must be deleted when the secret is disabled.
			Labels: map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
		},
		Data: map[string][]byte{
			"client_id": []byte("client-123"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-instance",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, secret, instance).
		Build()

	reconciler := &Reconciler{
		BaseReconciler: common.BaseReconciler{Client: fakeClient},
	}

	err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, nil, "")
	if err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	deletedSecret := &corev1.Secret{}
	err = fakeClient.Get(ctx, client.ObjectKey{Name: secret.Name, Namespace: testNamespace}, deletedSecret)
	if err == nil {
		t.Fatal("expected secret to be deleted")
	}
}

func TestReconcileSecret_NoErrorWhenDisablingNonExistent(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	enabled := false
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-no-secret",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				Enabled: &enabled,
			},
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-instance",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, instance).
		Build()

	reconciler := &Reconciler{
		BaseReconciler: common.BaseReconciler{Client: fakeClient},
	}

	err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, nil, "")
	if err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}
}

// tokenParamSecret reconciles a client's credentials Secret and returns its data.
func tokenParamSecret(t *testing.T, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, apis ...client.Object) map[string][]byte {
	t.Helper()
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	objects := append([]client.Object{oidcClient, instance}, apis...)
	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}

	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	secret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{
		Name:      reconciler.GetSecretName(oidcClient),
		Namespace: testNamespace,
	}, secret); err != nil {
		t.Fatalf("expected secret to exist: %v", err)
	}
	return secret.Data
}

// clientWithAPIAccess builds a confidential client, which clientPermissions require. Its
// client secret is managed outside the cluster, so none has to be minted through Pocket-ID.
func clientWithAPIAccess(name string, keys *pocketidinternalv1alpha1.OIDCClientSecretKeys, grants ...pocketidinternalv1alpha1.OIDCClientAPIAccess) *pocketidinternalv1alpha1.PocketIDOIDCClient {
	storeClientSecret := false
	return &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: types.UID(name)},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			APIAccess: grants,
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				StoreClientSecret: &storeClientSecret,
				Keys:              keys,
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "client-api"},
	}
}

// assertKeys checks the given Secret keys. An empty value means the key must be absent.
func assertKeys(t *testing.T, data map[string][]byte, want map[string]string) {
	t.Helper()
	for key, value := range want {
		got, ok := data[key]
		if value == "" {
			if ok {
				t.Errorf("expected key %q to be absent, got %q", key, got)
			}
			continue
		}
		if !ok {
			t.Errorf("expected key %q to be present", key)
			continue
		}
		if string(got) != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}
}

func TestReconcileSecret_EmitsResourceAndScopes(t *testing.T) {
	api := readyAPI(nil)
	api.Status.Resource = "https://orders.example.com"

	data := tokenParamSecret(t, clientWithAPIAccess("test-api-access", nil,
		pocketidinternalv1alpha1.OIDCClientAPIAccess{
			APIRef:            pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
			ClientPermissions: []string{"sync:orders", "read:orders"},
		}), api)

	// One API, so the bare pair is written alongside the per-API pair.
	assertKeys(t, data, map[string]string{
		"resource":        "https://orders.example.com",
		"scopes":          "read:orders sync:orders",
		"resource_orders": "https://orders.example.com",
		"scopes_orders":   "read:orders sync:orders",
	})
}

func TestReconcileSecret_EmitsPerAPIKeysForMultipleResources(t *testing.T) {
	orders := readyAPI(nil)
	orders.Status.Resource = "https://orders.example.com"
	billing := readyAPI(nil)
	billing.Name = "billing"
	billing.Status.Resource = "https://billing.example.com"

	data := tokenParamSecret(t, clientWithAPIAccess("test-multi-api", nil,
		pocketidinternalv1alpha1.OIDCClientAPIAccess{
			APIRef:            pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
			ClientPermissions: []string{"sync:orders"},
		},
		pocketidinternalv1alpha1.OIDCClientAPIAccess{
			APIRef:            pocketidinternalv1alpha1.NamespacedAPIReference{Name: "billing"},
			ClientPermissions: []string{"read:invoices"},
		}), orders, billing)

	assertKeys(t, data, map[string]string{
		"resource_orders":  "https://orders.example.com",
		"scopes_orders":    "sync:orders",
		"resource_billing": "https://billing.example.com",
		"scopes_billing":   "read:invoices",
		// Two audiences, so the bare pair is left out.
		"resource": "",
		"scopes":   "",
	})
}

func TestReconcileSecret_EmitsResourceAndScopesUnderCustomKeys(t *testing.T) {
	api := readyAPI(nil)
	api.Status.Resource = "https://orders.example.com"

	data := tokenParamSecret(t, clientWithAPIAccess("test-api-access-keys",
		&pocketidinternalv1alpha1.OIDCClientSecretKeys{Resource: "audience", Scopes: "scope"},
		pocketidinternalv1alpha1.OIDCClientAPIAccess{
			APIRef:            pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
			ClientPermissions: []string{"read:orders"},
		}), api)

	// The custom names prefix the per-API keys too.
	assertKeys(t, data, map[string]string{
		"audience":        "https://orders.example.com",
		"scope":           "read:orders",
		"audience_orders": "https://orders.example.com",
		"scope_orders":    "read:orders",
		"resource":        "",
		"scopes":          "",
		"resource_orders": "",
		"scopes_orders":   "",
	})
}

func TestReconcileSecret_OmitsScopesWithoutClientPermissions(t *testing.T) {
	api := readyAPI(nil)
	api.Status.Resource = "https://orders.example.com"

	data := tokenParamSecret(t, clientWithAPIAccess("test-api-access-delegated", nil,
		pocketidinternalv1alpha1.OIDCClientAPIAccess{
			APIRef:               pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
			DelegatedPermissions: []string{"read:orders"},
		}), api)

	assertKeys(t, data, map[string]string{
		"resource":        "https://orders.example.com",
		"resource_orders": "https://orders.example.com",
		"scopes":          "",
		"scopes_orders":   "",
	})
}

func TestReconcileSecret_OmitsTokenParamsWithoutAPIAccess(t *testing.T) {
	data := tokenParamSecret(t, clientWithAPIAccess("test-no-api-access", nil))

	assertKeys(t, data, map[string]string{"resource": "", "scopes": ""})
}

func TestReconcileSecret_CreateForPublicClient(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-public-enabled",
			Namespace: testNamespace,
			UID:       "test-uid-public",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			IsPublic:     true,
			CallbackURLs: []string{"https://example.com/callback"},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
			ClientID: "client-789",
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-instance",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, instance).
		Build()

	reconciler := &Reconciler{
		BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient},
	}

	err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, nil, "")
	if err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	secret := &corev1.Secret{}
	err = fakeClient.Get(ctx, client.ObjectKey{
		Name:      "test-public-enabled-oidc-credentials",
		Namespace: testNamespace,
	}, secret)
	if err != nil {
		t.Fatalf("expected secret to exist: %v", err)
	}

	if _, ok := secret.Data["client_id"]; !ok {
		t.Error("expected secret to have client_id key")
	}
	if _, ok := secret.Data["client_secret"]; ok {
		t.Error("expected secret to NOT have client_secret key for public client")
	}
	if _, ok := secret.Data["issuer_url"]; !ok {
		t.Error("expected secret to have issuer_url key")
	}
}

// TestReconcileSecret_StoreClientSecretDisabled verifies the storeClientSecret=false
// semantics: an existing credential is never regenerated (a nil apiClient would error if
// the regenerate branch ran) — adopted clients get no client_secret key, a previously
// stored key is carried forward untouched, and the manual regenerate annotation is
// ignored. Only a client the operator just created (pendingInitialMint) mints and stores
// its initial secret.
func TestReconcileSecret_StoreClientSecretDisabled(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	existingSecretWithKey := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-no-store-oidc-credentials",
			Namespace: testNamespace,
			Labels:    common.ManagedByLabels(nil),
		},
		Data: map[string][]byte{"client_id": []byte("client-123"), "client_secret": []byte("minted-earlier")},
	}

	for _, tc := range []struct {
		name            string
		existingSecret  *corev1.Secret
		regenAnnotation bool
		pendingMint     bool
		generated       *pid.OIDCClientSecretCreatedDto // secret Pocket-ID generated with the client
		wantKey         string                          // expected client_secret value; empty means the key must be absent
		wantRegenCalls  int
	}{
		{name: "adopted client never mints"},
		{name: "previously stored key is carried forward", existingSecret: existingSecretWithKey, wantKey: "minted-earlier"},
		{name: "manual regenerate annotation is ignored", existingSecret: existingSecretWithKey.DeepCopy(), regenAnnotation: true, wantKey: "minted-earlier"},
		{name: "newly created client mints and stores", pendingMint: true, wantKey: "rotated-secret", wantRegenCalls: 1},
		{
			name:        "newly created client stores the secret Pocket-ID generated",
			pendingMint: true,
			generated: createdSecret(pid.OIDCClientSecretDto{ID: "generated", Prefix: pocketid.SecretPrefix("generated-secret"), IsActive: true},
				"generated-secret"),
			wantKey: "generated-secret",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-no-store",
					Namespace: testNamespace,
					UID:       "test-uid-no-store",
				},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					CallbackURLs: []string{"https://example.com/callback"},
					Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
						StoreClientSecret: new(false),
					},
				},
				Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
					ClientID: "client-123",
				},
			}
			if tc.regenAnnotation {
				oidcClient.Annotations = map[string]string{"pocketid.internal/regenerate-client-secret": "true"}
			}

			instance := &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-instance",
					Namespace: testNamespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					AppURL:        "http://test.example.com",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
				},
			}

			objs := []client.Object{oidcClient, instance}
			if tc.existingSecret != nil {
				objs = append(objs, tc.existingSecret)
			}
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(objs...).
				WithStatusSubresource(oidcClient).
				Build()

			reconciler := &Reconciler{
				BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient},
			}

			key := client.ObjectKeyFromObject(oidcClient)
			if tc.pendingMint {
				reconciler.pendingInitialMint = map[types.NamespacedName]*pid.OIDCClientSecretCreatedDto{key: tc.generated}
			}

			// Only the pending-mint case gets a working API client; the others use nil,
			// which would error if any regenerate branch ran.
			var apiClient *pocketid.Client
			regenCalls := 0
			if tc.pendingMint {
				apiClient = clientSecretClient(t, "rotated-secret", &regenCalls)
			}

			var observed []pid.OIDCClientSecretDto
			if tc.generated != nil {
				observed = []pid.OIDCClientSecretDto{secretOf(*tc.generated)}
			}
			if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
				t.Fatalf("ReconcileSecret returned error: %v", err)
			}

			if regenCalls != tc.wantRegenCalls {
				t.Errorf("expected %d regenerate calls, got %d", tc.wantRegenCalls, regenCalls)
			}
			if _, pending := reconciler.pendingInitialMint[key]; pending {
				t.Error("expected pendingInitialMint to be cleared after the secret write")
			}

			secret := &corev1.Secret{}
			if err := fakeClient.Get(ctx, client.ObjectKey{
				Name:      "test-no-store-oidc-credentials",
				Namespace: testNamespace,
			}, secret); err != nil {
				t.Fatalf("expected secret to exist: %v", err)
			}

			if got := string(secret.Data["client_secret"]); got != tc.wantKey {
				t.Errorf("expected client_secret %q, got %q", tc.wantKey, got)
			}
			if _, ok := secret.Data["client_id"]; !ok {
				t.Error("expected secret to have client_id key")
			}
			if _, ok := secret.Data["issuer_url"]; !ok {
				t.Error("expected secret to have issuer_url key")
			}
		})
	}
}

// TestReconcileSecret_StoreClientSecretDisabledClearsRotationGauges guards against stale
// rotation metrics: when rotation and storeClientSecret are turned off in the same update,
// the regeneration block is skipped entirely, so the skip path itself must record the
// schedule as disabled and delete the schedule gauges left by the previously enabled config.
func TestReconcileSecret_StoreClientSecretDisabledClearsRotationGauges(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	const name = "test-no-store-gauges"

	// Simulate gauges left behind by a previously enabled rotation schedule.
	metrics.SetOIDCClientRotationEnabled(testNamespace, name, true)
	metrics.SetOIDCClientRotationSchedule(testNamespace, name, 3600, 1_700_000_000, 1_700_003_600)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, UID: "test-uid-no-store-gauges"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/callback"},
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{
				StoreClientSecret: new(false),
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "client-gauges"},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(oidcClient, instance).Build()
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}

	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	if got := testutil.ToFloat64(metrics.OIDCClientRotationEnabled.WithLabelValues(testNamespace, name)); got != 0 {
		t.Errorf("expected rotation enabled gauge to be 0, got %v", got)
	}
	// DeleteLabelValues reports whether the series existed; the schedule gauges must be gone.
	if metrics.OIDCClientRotationIntervalSeconds.DeleteLabelValues(testNamespace, name) {
		t.Error("expected rotation interval gauge to have been deleted")
	}
	if metrics.OIDCClientLastRotationTimestamp.DeleteLabelValues(testNamespace, name) {
		t.Error("expected last rotation timestamp gauge to have been deleted")
	}
	if metrics.OIDCClientNextRotationTimestamp.DeleteLabelValues(testNamespace, name) {
		t.Error("expected next rotation timestamp gauge to have been deleted")
	}
}

// TestCreateOrAdoptOIDCClient_PendingInitialMint verifies the provenance marker that lets
// storeClientSecret=false mint the initial secret for brand-new clients only: creating a
// client sets pendingInitialMint, carrying the secret Pocket-ID generated with it, and adopting
// an existing one does not.
func TestCreateOrAdoptOIDCClient_PendingInitialMint(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	for _, tc := range []struct {
		name        string
		handler     http.HandlerFunc
		wantPending bool
		wantValue   string
	}{
		{
			name: "created client is marked for initial mint",
			handler: func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodGet && req.URL.Path == "/api/admin/oidc/clients":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"data":[]}`))
				case req.Method == http.MethodPost && req.URL.Path == "/api/admin/oidc/clients":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"id":"new-id","name":"mint-client","callbackURLs":[],"logoutCallbackURLs":[],"createdSecret":{"id":"generated","secret":"generated-value"}}`))
				default:
					http.NotFound(w, req)
				}
			},
			wantPending: true,
			wantValue:   "generated-value",
		},
		{
			name: "created client without a generated secret is still marked for initial mint",
			handler: func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case req.Method == http.MethodGet && req.URL.Path == "/api/admin/oidc/clients":
					_, _ = w.Write([]byte(`{"data":[]}`))
				case req.Method == http.MethodPost && req.URL.Path == "/api/admin/oidc/clients":
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"id":"new-id","name":"mint-client","createdSecret":{"id":"generated","secret":""}}`))
				default:
					http.NotFound(w, req)
				}
			},
			wantPending: true,
		},
		{
			name: "adopted client is not marked for initial mint",
			handler: func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodGet && req.URL.Path == "/api/admin/oidc/clients" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"data":[{"id":"existing-id","name":"mint-client","callbackURLs":[],"logoutCallbackURLs":[]}]}`))
					return
				}
				http.NotFound(w, req)
			},
			wantPending: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "mint-client", Namespace: testNamespace},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					CallbackURLs: []string{"https://example.com/cb"},
				},
			}

			r := newPushStateOIDCReconciler(scheme, oidcClient)

			apiClient := pocketidtest.NewClient(t, tc.handler)

			requeue, err := r.createOrAdoptOIDCClient(ctx, oidcClient, apiClient)
			if err != nil {
				t.Fatalf("createOrAdoptOIDCClient returned error: %v", err)
			}
			if !requeue {
				t.Error("expected requeue after create/adopt")
			}

			key := client.ObjectKeyFromObject(oidcClient)
			initial, got := r.pendingInitialMint[key]
			if got != tc.wantPending {
				t.Errorf("pendingInitialMint = %v, want %v", got, tc.wantPending)
			}
			if (initial == nil) != (tc.wantValue == "") || (initial != nil && initial.Secret != tc.wantValue) {
				t.Errorf("pending secret = %+v, want value %q", initial, tc.wantValue)
			}
		})
	}
}

// TestAdvanceInstanceRotationStatus covers the min-spacing aggregate self-heal: the secret's
// lastRotatedAtAnnotation is the durable source of truth, and instance.Status.LastRotatedClientSecret
// must converge to it on a later reconcile even if the original status write was lost — without ever
// regressing a value another client already moved past.
func TestAdvanceInstanceRotationStatus(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	t1 := time.Now().UTC().Truncate(time.Second)
	t2 := t1.Add(time.Hour)

	secretWith := func(ts *time.Time) *corev1.Secret {
		s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "sec", Namespace: testNamespace}}
		if ts != nil {
			s.Annotations = map[string]string{lastScheduledRotationAtAnnotation: ts.Format(time.RFC3339)}
		}
		return s
	}
	instanceWith := func(ts *time.Time) *pocketidinternalv1alpha1.PocketIDInstance {
		inst := &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		}
		if ts != nil {
			inst.Status.LastRotatedClientSecret = &metav1.Time{Time: *ts}
		}
		return inst
	}
	tp := func(ts time.Time) *time.Time { return &ts }

	tests := []struct {
		name        string
		storedAgg   *time.Time // aggregate persisted on the API server (what APIReader sees)
		cachedAgg   *time.Time // aggregate on the in-scope (possibly stale) instance
		annotation  *time.Time // secret's lastRotatedAtAnnotation, nil = no annotation
		rotatedNow  bool       // whether the rotation happened in this same reconcile
		wantStored  *time.Time // expected persisted aggregate after the call
		wantPatched bool       // whether the stored object should have changed
	}{
		{
			name:        "self-heal from lost write",
			storedAgg:   nil, // previous reconcile rotated but failed to persist this
			cachedAgg:   nil,
			annotation:  tp(t1),
			rotatedNow:  false, // not this reconcile → genuine lost-write
			wantStored:  tp(t1),
			wantPatched: true,
		},
		{
			name:        "expected advance after this reconcile's rotation",
			storedAgg:   nil, // we are the first writer of the aggregate for this rotation
			cachedAgg:   nil,
			annotation:  tp(t1),
			rotatedNow:  true,
			wantStored:  tp(t1),
			wantPatched: true,
		},
		{
			name:       "already in sync skips the write",
			storedAgg:  tp(t1),
			cachedAgg:  tp(t1),
			annotation: tp(t1),
			wantStored: tp(t1),
		},
		{
			name:       "stale cache but fresh already ahead does not regress",
			storedAgg:  tp(t2), // another client already advanced it past us
			cachedAgg:  nil,    // our cached view is behind, forcing the fresh read
			annotation: tp(t1),
			wantStored: tp(t2),
		},
		{
			// A manual-only rotation never writes lastScheduledRotationAtAnnotation, so the
			// aggregate must not move even though the secret was rotated.
			name:       "manual rotation (no scheduled annotation) does not advance",
			storedAgg:  nil,
			cachedAgg:  nil,
			annotation: nil,
			wantStored: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stored := instanceWith(tc.storedAgg)
			fakeClient := fake.NewClientBuilder().
				WithScheme(scheme).
				WithObjects(stored).
				WithStatusSubresource(stored).
				Build()

			reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}

			// The in-scope instance carries the (possibly stale) cached aggregate.
			cached := instanceWith(tc.cachedAgg)
			cached.ResourceVersion = stored.ResourceVersion

			if err := reconciler.advanceInstanceRotationStatus(context.Background(), cached, secretWith(tc.annotation), tc.rotatedNow); err != nil {
				t.Fatalf("advanceInstanceRotationStatus returned error: %v", err)
			}

			got := &pocketidinternalv1alpha1.PocketIDInstance{}
			if err := fakeClient.Get(context.Background(), client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, got); err != nil {
				t.Fatalf("failed to get instance: %v", err)
			}

			switch {
			case tc.wantStored == nil && got.Status.LastRotatedClientSecret != nil:
				t.Fatalf("expected aggregate to stay unset, got %v", got.Status.LastRotatedClientSecret)
			case tc.wantStored != nil && got.Status.LastRotatedClientSecret == nil:
				t.Fatalf("expected aggregate %v, got nil", tc.wantStored)
			case tc.wantStored != nil && !got.Status.LastRotatedClientSecret.Time.Equal(*tc.wantStored):
				t.Fatalf("expected aggregate %v, got %v", tc.wantStored, got.Status.LastRotatedClientSecret.Time)
			}

			if tc.wantPatched && got.ResourceVersion == stored.ResourceVersion {
				t.Fatalf("expected a status write but resourceVersion was unchanged (%s)", got.ResourceVersion)
			}
		})
	}
}

// rotationSecretClient talks to fake client-secret endpoints.
func rotationSecretClient(t *testing.T) *pocketid.Client {
	t.Helper()
	return clientSecretClient(t, "rotated-secret", nil)
}

// clientSecretClient talks to client-secret endpoints that behave the way Pocket-ID does — creates
// append and return the value, lists omit values, deletes remove — so retirement runs against a set
// that actually changes. creates, when non-nil, counts the creates.
func clientSecretClient(t *testing.T, secret string, creates *int) *pocketid.Client {
	t.Helper()
	var mu sync.Mutex
	var ids []string
	return pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			if creates != nil {
				*creates++
			}
			ids = append(ids, "created-"+secret)
			writeCreatedClientSecret(w, secret)
		case http.MethodDelete:
			deleted := path.Base(r.URL.Path)
			ids = slices.DeleteFunc(ids, func(id string) bool { return id == deleted })
			w.WriteHeader(http.StatusNoContent)
		default:
			entries := make([]string, 0, len(ids))
			for _, id := range ids {
				entries = append(entries, fmt.Sprintf(`{"id":%q,"prefix":%q,"isActive":true}`, id, pocketid.SecretPrefix(secret)))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(entries, ","))
		}
	}))
}

// writeCreatedClientSecret answers a create the way Pocket-ID does: 201 with the new secret's ID
// and the clear-text prefix the operator recognises it by.
func writeCreatedClientSecret(w http.ResponseWriter, secret string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, `{"id":%q,"prefix":%q,"secret":%q,"isActive":true}`,
		"created-"+secret, pocketid.SecretPrefix(secret), secret)
}

// TestReconcileSecret_ScheduledRotation verifies a scheduled rotation writes BOTH secret
// annotations, mirrors the per-client LastRotatedAt, and advances the instance aggregate.
func TestReconcileSecret_ScheduledRotation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "rot-client", Namespace: testNamespace, UID: "rot-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "rot-id"},
	}

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "rot-client-oidc-credentials",
			Namespace: testNamespace,
			// Last rotation was 48h ago and the 24h interval has elapsed → rotation is due.
			Annotations: map[string]string{
				lastRotatedAtAnnotation: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339),
			},
		},
		Data: map[string][]byte{
			"client_id":     []byte("rot-id"),
			"client_secret": []byte("old-secret"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	apiClient := rotationSecretClient(t)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	gotSecret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, gotSecret); err != nil {
		t.Fatalf("get secret: %v", err)
	}
	if got := string(gotSecret.Data["client_secret"]); got != "rotated-secret" {
		t.Errorf("expected rotated client_secret, got %q", got)
	}
	if _, ok := gotSecret.Annotations[lastRotatedAtAnnotation]; !ok {
		t.Error("expected lastRotatedAtAnnotation to be set")
	}
	if _, ok := gotSecret.Annotations[lastScheduledRotationAtAnnotation]; !ok {
		t.Error("expected lastScheduledRotationAtAnnotation to be set for a scheduled rotation")
	}

	gotInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, gotInstance); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if gotInstance.Status.LastRotatedClientSecret == nil {
		t.Error("expected instance LastRotatedClientSecret to advance for a scheduled rotation")
	}

	gotClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "rot-client", Namespace: testNamespace}, gotClient); err != nil {
		t.Fatalf("get oidcclient: %v", err)
	}
	if gotClient.Status.LastRotatedAt == nil {
		t.Error("expected oidcclient LastRotatedAt to be mirrored")
	}
}

// TestReconcileSecret_WindowDrivenRotation is the window-driven analog of the scheduled-rotation
// round trip: no interval, only a maintenance window that is currently open with a missed opening
// owed. It must rotate the secret, stamp both rotation annotations, advance the instance aggregate,
// and mirror status — proving window-driven rotations are first-class scheduled rotations.
func TestReconcileSecret_WindowDrivenRotation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	// A daily window that opened a minute ago and stays open 30m → reliably open now.
	opened := time.Now().Add(-1 * time.Minute)
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "rot-client", Namespace: testNamespace, UID: "rot-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled: true,
				Window: &pocketidinternalv1alpha1.RotationWindow{
					Opens:       fmt.Sprintf("%d %d * * *", opened.Minute(), opened.Hour()),
					ClosesAfter: metav1.Duration{Duration: 30 * time.Minute},
				},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "rot-id"},
	}

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "rot-client-oidc-credentials",
			Namespace: testNamespace,
			// Last rotation was 48h ago, before this opening → an opening is owed.
			Annotations: map[string]string{
				lastRotatedAtAnnotation: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339),
			},
		},
		Data: map[string][]byte{
			"client_id":     []byte("rot-id"),
			"client_secret": []byte("old-secret"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	apiClient := rotationSecretClient(t)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	gotSecret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, gotSecret); err != nil {
		t.Fatalf("get secret: %v", err)
	}
	if got := string(gotSecret.Data["client_secret"]); got != "rotated-secret" {
		t.Errorf("expected rotated client_secret, got %q", got)
	}
	if _, ok := gotSecret.Annotations[lastRotatedAtAnnotation]; !ok {
		t.Error("expected lastRotatedAtAnnotation to be set")
	}
	if _, ok := gotSecret.Annotations[lastScheduledRotationAtAnnotation]; !ok {
		t.Error("expected lastScheduledRotationAtAnnotation to be set for a window-driven scheduled rotation")
	}

	gotInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, gotInstance); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if gotInstance.Status.LastRotatedClientSecret == nil {
		t.Error("expected instance LastRotatedClientSecret to advance for a window-driven rotation")
	}

	gotClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "rot-client", Namespace: testNamespace}, gotClient); err != nil {
		t.Fatalf("get oidcclient: %v", err)
	}
	if gotClient.Status.LastRotatedAt == nil {
		t.Error("expected oidcclient LastRotatedAt to be mirrored")
	}
}

// TestReconcileSecret_ManualRotation verifies a manual (annotation-triggered) rotation writes
// only lastRotatedAtAnnotation and mirrors LastRotatedAt, but does NOT write the scheduled
// annotation or advance the instance aggregate.
func TestReconcileSecret_ManualRotation(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "man-client",
			Namespace:   testNamespace,
			UID:         "man-uid",
			Annotations: map[string]string{"pocketid.internal/regenerate-client-secret": "true"},
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "man-id"},
	}

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "man-client-oidc-credentials", Namespace: testNamespace},
		Data: map[string][]byte{
			"client_id":     []byte("man-id"),
			"client_secret": []byte("old-secret"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	apiClient := rotationSecretClient(t)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	gotSecret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, gotSecret); err != nil {
		t.Fatalf("get secret: %v", err)
	}
	if got := string(gotSecret.Data["client_secret"]); got != "rotated-secret" {
		t.Errorf("expected rotated client_secret, got %q", got)
	}
	if _, ok := gotSecret.Annotations[lastRotatedAtAnnotation]; !ok {
		t.Error("expected lastRotatedAtAnnotation to be set for a manual rotation")
	}
	if _, ok := gotSecret.Annotations[lastScheduledRotationAtAnnotation]; ok {
		t.Error("manual rotation must NOT set lastScheduledRotationAtAnnotation")
	}

	gotInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, gotInstance); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if gotInstance.Status.LastRotatedClientSecret != nil {
		t.Errorf("manual rotation must NOT advance the instance aggregate, got %v", gotInstance.Status.LastRotatedClientSecret)
	}

	gotClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "man-client", Namespace: testNamespace}, gotClient); err != nil {
		t.Fatalf("get oidcclient: %v", err)
	}
	if gotClient.Status.LastRotatedAt == nil {
		t.Error("expected oidcclient LastRotatedAt to be mirrored for a manual rotation")
	}
}

// TestReconcileSecret_InitialCreationIsNotScheduled is the regression guard for the most
// dangerous annotation-drift case: a confidential client with rotation ENABLED whose secret does
// not exist yet. This first reconcile must perform an "initial" (unscheduled) creation — it stamps
// lastRotatedAtAnnotation to start the interval clock, but must NOT stamp the scheduled annotation
// and must NOT advance the instance aggregate. If initial creations counted as scheduled
// rotations, a fleet of newly-created clients would each consume the instance-wide min-spacing
// budget and starve one another.
func TestReconcileSecret_InitialCreationIsNotScheduled(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "init-client", Namespace: testNamespace, UID: "init-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			// Rotation is enabled, but with no secret yet the secret must still be created via the
			// initial (unscheduled) path rather than treated as a scheduled rotation.
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "init-id"},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	// No existing secret in the store → initial creation.
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	apiClient := rotationSecretClient(t)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	gotSecret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "init-client-oidc-credentials", Namespace: testNamespace}, gotSecret); err != nil {
		t.Fatalf("expected secret to be created: %v", err)
	}
	if got := string(gotSecret.Data["client_secret"]); got != "rotated-secret" {
		t.Errorf("expected a freshly generated client_secret, got %q", got)
	}
	// lastRotatedAtAnnotation IS set: initial creation is a rotation and must start the clock.
	if _, ok := gotSecret.Annotations[lastRotatedAtAnnotation]; !ok {
		t.Error("expected lastRotatedAtAnnotation to be set on initial creation")
	}
	// scheduled annotation must NOT be set: initial creation is not a scheduled rotation.
	if _, ok := gotSecret.Annotations[lastScheduledRotationAtAnnotation]; ok {
		t.Error("initial creation must NOT set lastScheduledRotationAtAnnotation")
	}

	// The instance aggregate must NOT advance — otherwise creating N clients would each consume
	// the global min-spacing budget.
	gotInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, gotInstance); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if gotInstance.Status.LastRotatedClientSecret != nil {
		t.Errorf("initial creation must NOT advance the instance aggregate, got %v", gotInstance.Status.LastRotatedClientSecret)
	}
}

// TestReconcileSecret_NotDuePreservesAnnotations is the regression guard against annotation drift
// on the steady-state path: a reconcile that does NOT rotate must leave the secret untouched. The
// existing lastRotatedAtAnnotation must survive byte-for-byte (re-stamping it would silently reset
// the interval anchor so the secret never rotates), the client_secret must stay as-is, no scheduled
// annotation may appear, and the instance aggregate must not move. A nil apiClient guarantees the
// test fails loudly if the code ever attempts a rotation it shouldn't.
func TestReconcileSecret_NotDuePreservesAnnotations(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	// Last rotation 1h ago against a 24h interval → not due.
	origRotatedAt := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "steady-client", Namespace: testNamespace, UID: "steady-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "steady-id"},
	}

	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "steady-client-oidc-credentials",
			Namespace:   testNamespace,
			Annotations: map[string]string{lastRotatedAtAnnotation: origRotatedAt},
		},
		Data: map[string][]byte{
			"client_id":     []byte("steady-id"),
			"client_secret": []byte("old-secret"),
		},
	}

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	// nil apiClient: the not-due path must never call the rotation endpoint. If it tries, the
	// regenerate branch errors on the nil client and the test fails.
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, nil, observedSecretFor("old-secret"), ""); err != nil {
		t.Fatalf("ReconcileSecret returned error: %v", err)
	}

	gotSecret := &corev1.Secret{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, gotSecret); err != nil {
		t.Fatalf("get secret: %v", err)
	}
	if got := string(gotSecret.Data["client_secret"]); got != "old-secret" {
		t.Errorf("not-due reconcile must preserve the existing client_secret, got %q", got)
	}
	if got := gotSecret.Annotations[lastRotatedAtAnnotation]; got != origRotatedAt {
		t.Errorf("not-due reconcile must preserve lastRotatedAtAnnotation verbatim (anchor drift): got %q, want %q", got, origRotatedAt)
	}
	if _, ok := gotSecret.Annotations[lastScheduledRotationAtAnnotation]; ok {
		t.Error("not-due reconcile must NOT create lastScheduledRotationAtAnnotation")
	}

	gotInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := fakeClient.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, gotInstance); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if gotInstance.Status.LastRotatedClientSecret != nil {
		t.Errorf("not-due reconcile must NOT advance the instance aggregate, got %v", gotInstance.Status.LastRotatedClientSecret)
	}
}

// TestRotationDue locks the three-gate decision, most importantly that min-spacing actually
// blocks a scheduled rotation (the thundering-herd guarantee) and the gate precedence.
func TestRotationDue(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := time.Now()
	ann := func(d time.Duration) map[string]string {
		return map[string]string{lastRotatedAtAnnotation: now.Add(d).UTC().Format(time.RFC3339)}
	}
	rot := func(interval time.Duration, window *pocketidinternalv1alpha1.RotationWindow) *pocketidinternalv1alpha1.ClientSecretRotation {
		return &pocketidinternalv1alpha1.ClientSecretRotation{
			Enabled:  true,
			Interval: &metav1.Duration{Duration: interval},
			Window:   window,
		}
	}
	tp := func(d time.Duration) *metav1.Time { ts := metav1.NewTime(now.Add(d)); return &ts }

	// winRot builds a window-driven rotation: enabled with a window but no interval, so the
	// window opening is the sole trigger.
	winRot := func(window *pocketidinternalv1alpha1.RotationWindow) *pocketidinternalv1alpha1.ClientSecretRotation {
		return &pocketidinternalv1alpha1.ClientSecretRotation{Enabled: true, Window: window}
	}
	// openNowWindow builds a daily window whose most recent opening was a minute ago and stays
	// open 30m, so it is reliably open right now regardless of wall-clock time.
	openNowWindow := func() *pocketidinternalv1alpha1.RotationWindow {
		opened := time.Now().Add(-1 * time.Minute)
		return &pocketidinternalv1alpha1.RotationWindow{
			Opens:       fmt.Sprintf("%d %d * * *", opened.Minute(), opened.Hour()),
			ClosesAfter: metav1.Duration{Duration: 30 * time.Minute},
		}
	}
	// missedWindow builds a daily window that opened two hours ago and closed an hour ago, so it
	// is reliably closed now with its most recent opening in the recent past — modelling a missed
	// opening for a secret last rotated before it.
	missedWindow := func() *pocketidinternalv1alpha1.RotationWindow {
		opened := time.Now().Add(-2 * time.Hour)
		return &pocketidinternalv1alpha1.RotationWindow{
			Opens:       fmt.Sprintf("%d %d * * *", opened.Minute(), opened.Hour()),
			ClosesAfter: metav1.Duration{Duration: time.Hour},
		}
	}

	// closedWindow opens at midnight Jan 1 and stays open 1h — effectively always closed.
	closedWindow := &pocketidinternalv1alpha1.RotationWindow{Opens: "0 0 1 1 *", ClosesAfter: metav1.Duration{Duration: time.Hour}}

	tests := []struct {
		name       string
		rotation   *pocketidinternalv1alpha1.ClientSecretRotation
		secretAnn  map[string]string
		minSpacing time.Duration
		lastGlobal *metav1.Time
		omitInst   bool // omit the instance from the store → APIReader read fails
		wantDue    bool
		wantErr    bool
		wantDefer  string
	}{
		{name: "nil rotation is never due", rotation: nil, secretAnn: ann(-48 * time.Hour)},
		{name: "disabled rotation is never due", rotation: &pocketidinternalv1alpha1.ClientSecretRotation{Enabled: false, Interval: &metav1.Duration{Duration: time.Hour}}, secretAnn: ann(-48 * time.Hour)},
		{name: "interval not elapsed blocks", rotation: rot(24*time.Hour, nil), secretAnn: ann(-1 * time.Hour)},
		{name: "due when interval elapsed and spacing ok", rotation: rot(24*time.Hour, nil), secretAnn: ann(-48 * time.Hour), wantDue: true},
		{name: "window closed defers", rotation: rot(24*time.Hour, closedWindow), secretAnn: ann(-48 * time.Hour), wantDefer: "window_closed"},
		{name: "min-spacing blocks the herd", rotation: rot(24*time.Hour, nil), secretAnn: ann(-48 * time.Hour), minSpacing: time.Hour, lastGlobal: tp(-30 * time.Minute), wantDefer: "min_spacing"},
		{name: "min-spacing met allows rotation", rotation: rot(24*time.Hour, nil), secretAnn: ann(-48 * time.Hour), minSpacing: time.Hour, lastGlobal: tp(-90 * time.Minute), wantDue: true},
		{name: "invalid window config errors", rotation: rot(24*time.Hour, &pocketidinternalv1alpha1.RotationWindow{Opens: "* * * * *", ClosesAfter: metav1.Duration{Duration: 2 * time.Minute}}), secretAnn: ann(-48 * time.Hour), wantErr: true, wantDefer: "window_error"},
		{name: "APIReader failure errors", rotation: rot(24*time.Hour, nil), secretAnn: ann(-48 * time.Hour), omitInst: true, wantErr: true},

		// Window-driven rotation: interval unset, the window opening is the trigger.
		{name: "window-driven due when open and never rotated", rotation: winRot(openNowWindow()), wantDue: true},
		{name: "window-driven due when open and last rotation predates opening", rotation: winRot(openNowWindow()), secretAnn: ann(-48 * time.Hour), wantDue: true},
		{name: "window-driven not due when already rotated this opening", rotation: winRot(openNowWindow()), secretAnn: ann(-30 * time.Second)},
		// A missed opening (the window opened since the last rotation but is now closed) defers as
		// window_missed — distinct from interval mode's window_closed, which is healthy waiting for
		// an upcoming window rather than an opening that came and went unserved.
		{name: "window-driven missed opening defers as window_missed", rotation: winRot(missedWindow()), secretAnn: ann(-48 * time.Hour), wantDefer: "window_missed"},
		// No opening has occurred since the last rotation (closedWindow last fired Jan 1, before the
		// recent rotation), so nothing is owed and there is no deferral.
		{name: "window-driven not owed when no opening since last rotation", rotation: winRot(closedWindow), secretAnn: ann(-48 * time.Hour)},
		{name: "window-driven invalid window errors", rotation: winRot(&pocketidinternalv1alpha1.RotationWindow{Opens: "* * * * *", ClosesAfter: metav1.Duration{Duration: 2 * time.Minute}}), secretAnn: ann(-48 * time.Hour), wantErr: true, wantDefer: "window_error"},
		{name: "window-driven honors min-spacing", rotation: winRot(openNowWindow()), secretAnn: ann(-48 * time.Hour), minSpacing: time.Hour, lastGlobal: tp(-30 * time.Minute), wantDefer: "min_spacing"},
		{name: "window-driven due when min-spacing met", rotation: winRot(openNowWindow()), secretAnn: ann(-48 * time.Hour), minSpacing: time.Hour, lastGlobal: tp(-90 * time.Minute), wantDue: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: testNamespace},
				Spec:       pocketidinternalv1alpha1.PocketIDOIDCClientSpec{ClientSecretRotation: tc.rotation},
			}
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "c-oidc-credentials", Namespace: testNamespace, Annotations: tc.secretAnn}}
			instance := &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
			}
			if tc.minSpacing > 0 {
				instance.Spec.OIDCClientRotation = &pocketidinternalv1alpha1.OIDCClientRotationConfig{MinSpacing: metav1.Duration{Duration: tc.minSpacing}}
			}
			instance.Status.LastRotatedClientSecret = tc.lastGlobal

			builder := fake.NewClientBuilder().WithScheme(scheme)
			if !tc.omitInst {
				builder = builder.WithObjects(instance)
			}
			fakeClient := builder.Build()

			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
			eval, err := r.rotationDue(ctx, oidcClient, instance, secret)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if eval.deferReason != tc.wantDefer {
					t.Errorf("deferReason = %q, want %q", eval.deferReason, tc.wantDefer)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if eval.due != tc.wantDue {
				t.Errorf("rotationDue = %v, want %v", eval.due, tc.wantDue)
			}
			if eval.deferReason != tc.wantDefer {
				t.Errorf("deferReason = %q, want %q", eval.deferReason, tc.wantDefer)
			}
		})
	}
}

// TestRotationTrigger exercises the trigger dispatcher (the only mode-specific seam) in both modes
// against a fixed clock. The window opens at 1am daily and stays open 4h (opens 1am, closes 5am);
// the most recent fire relative to the test instants is 1am on Jan 31.
func TestRotationTrigger(t *testing.T) {
	opensAt := time.Date(2026, 1, 31, 1, 0, 0, 0, time.UTC)
	insideWindow := time.Date(2026, 1, 31, 2, 0, 0, 0, time.UTC)
	outsideWindow := time.Date(2026, 1, 31, 6, 0, 0, 0, time.UTC)
	elapsedLR := time.Date(2026, 1, 29, 2, 0, 0, 0, time.UTC) // > 24h before either instant
	freshLR := opensAt                                        // 1h before insideWindow → interval not elapsed

	win4h := &pocketidinternalv1alpha1.RotationWindow{Opens: "0 1 * * *", ClosesAfter: metav1.Duration{Duration: 4 * time.Hour}}
	invalidWin := &pocketidinternalv1alpha1.RotationWindow{Opens: "* * * * *", ClosesAfter: metav1.Duration{Duration: 2 * time.Minute}}
	iv := func(w *pocketidinternalv1alpha1.RotationWindow) *pocketidinternalv1alpha1.ClientSecretRotation {
		return &pocketidinternalv1alpha1.ClientSecretRotation{Enabled: true, Interval: &metav1.Duration{Duration: 24 * time.Hour}, Window: w}
	}
	wd := func(w *pocketidinternalv1alpha1.RotationWindow) *pocketidinternalv1alpha1.ClientSecretRotation {
		return &pocketidinternalv1alpha1.ClientSecretRotation{Enabled: true, Window: w}
	}

	tests := []struct {
		name          string
		rotation      *pocketidinternalv1alpha1.ClientSecretRotation
		lastRotated   time.Time
		creation      time.Time
		now           time.Time
		wantOwed      bool
		wantWindow    bool // expected windowOpen
		wantHasWindow bool
		wantErr       bool
	}{
		// Interval-driven.
		{name: "interval elapsed, no window", rotation: iv(nil), lastRotated: elapsedLR, now: insideWindow, wantOwed: true},
		{name: "interval not elapsed, no window", rotation: iv(nil), lastRotated: freshLR, now: insideWindow},
		{name: "interval elapsed, window open", rotation: iv(win4h), lastRotated: elapsedLR, now: insideWindow, wantOwed: true, wantWindow: true, wantHasWindow: true},
		{name: "interval elapsed, window closed", rotation: iv(win4h), lastRotated: elapsedLR, now: outsideWindow, wantOwed: true, wantHasWindow: true},
		// The window is only evaluated once owed, so an invalid window is harmless until the interval fires.
		{name: "interval not elapsed, invalid window not evaluated", rotation: iv(invalidWin), lastRotated: freshLR, now: insideWindow, wantHasWindow: true},
		{name: "interval elapsed, invalid window errors", rotation: iv(invalidWin), lastRotated: elapsedLR, now: insideWindow, wantHasWindow: true, wantErr: true},

		// Window-driven.
		{name: "window-driven owed and open", rotation: wd(win4h), lastRotated: elapsedLR, now: insideWindow, wantOwed: true, wantWindow: true, wantHasWindow: true},
		{name: "window-driven owed but closed (missed opening)", rotation: wd(win4h), lastRotated: elapsedLR, now: outsideWindow, wantOwed: true, wantHasWindow: true},
		{name: "window-driven not owed (already rotated this opening)", rotation: wd(win4h), lastRotated: opensAt.Add(30 * time.Minute), now: insideWindow, wantWindow: true, wantHasWindow: true},
		{name: "window-driven never rotated is anchored on creation", rotation: wd(win4h), creation: elapsedLR, now: insideWindow, wantOwed: true, wantWindow: true, wantHasWindow: true},
		{name: "window-driven invalid window errors", rotation: wd(invalidWin), lastRotated: elapsedLR, now: insideWindow, wantHasWindow: true, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			owed, windowOpen, hasWindow, err := rotationTrigger(tc.rotation, tc.lastRotated, tc.creation, tc.now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if hasWindow != tc.wantHasWindow {
				t.Errorf("hasWindow = %v, want %v", hasWindow, tc.wantHasWindow)
			}
			if tc.wantErr {
				return // owed/windowOpen are unspecified on error
			}
			if owed != tc.wantOwed {
				t.Errorf("owed = %v, want %v", owed, tc.wantOwed)
			}
			if windowOpen != tc.wantWindow {
				t.Errorf("windowOpen = %v, want %v", windowOpen, tc.wantWindow)
			}
		})
	}
}

// TestSecretRegenDecision pins the scheduled-vs-manual-vs-initial classification that drives
// whether the scheduled annotation and instance aggregate get written.
func TestSecretRegenDecision(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	now := time.Now()
	const secretName = "c-oidc-credentials"
	dueRotation := &pocketidinternalv1alpha1.ClientSecretRotation{Enabled: true, Interval: &metav1.Duration{Duration: 24 * time.Hour}}
	// windowDueRotation is interval-less: a daily window that opened a minute ago (open 30m), so a
	// secret last rotated long before now is due right now and classified as a scheduled rotation.
	opened := now.Add(-1 * time.Minute)
	windowDueRotation := &pocketidinternalv1alpha1.ClientSecretRotation{
		Enabled: true,
		Window: &pocketidinternalv1alpha1.RotationWindow{
			Opens:       fmt.Sprintf("%d %d * * *", opened.Minute(), opened.Hour()),
			ClosesAfter: metav1.Duration{Duration: 30 * time.Minute},
		},
	}

	fullSecret := func(annAge time.Duration) *corev1.Secret {
		return &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:        secretName,
				Namespace:   testNamespace,
				Annotations: map[string]string{lastRotatedAtAnnotation: now.Add(annAge).UTC().Format(time.RFC3339)},
			},
			Data: map[string][]byte{"client_id": []byte("c-id"), "client_secret": []byte("old")},
		}
	}

	tests := []struct {
		name            string
		regenAnnotation bool
		staleAnnotation bool // only the cached copy still carries the annotation
		rotation        *pocketidinternalv1alpha1.ClientSecretRotation
		secret          *corev1.Secret // nil = not in the store
		wantRegen       bool
		wantScheduled   bool
	}{
		{name: "missing secret is initial creation", secret: nil, wantRegen: true, wantScheduled: false},
		{name: "missing client_secret regenerates unscheduled", secret: &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: testNamespace}, Data: map[string][]byte{"client_id": []byte("c-id")}}, wantRegen: true, wantScheduled: false},
		{name: "empty client_secret regenerates unscheduled", secret: &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: testNamespace}, Data: map[string][]byte{"client_secret": {}}}, wantRegen: true},
		{name: "manual annotation regenerates unscheduled", regenAnnotation: true, secret: fullSecret(-1 * time.Hour), wantRegen: true, wantScheduled: false},
		{name: "annotation already removed upstream does not regenerate", staleAnnotation: true, secret: fullSecret(-1 * time.Hour), wantRegen: false, wantScheduled: false},
		{name: "scheduled rotation due", rotation: dueRotation, secret: fullSecret(-48 * time.Hour), wantRegen: true, wantScheduled: true},
		{name: "not due does not regenerate", rotation: dueRotation, secret: fullSecret(-1 * time.Hour), wantRegen: false, wantScheduled: false},
		{name: "window-driven rotation due is scheduled", rotation: windowDueRotation, secret: fullSecret(-48 * time.Hour), wantRegen: true, wantScheduled: true},
		{name: "window-driven already rotated this opening is not due", rotation: windowDueRotation, secret: fullSecret(-30 * time.Second), wantRegen: false, wantScheduled: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: testNamespace},
				Spec:       pocketidinternalv1alpha1.PocketIDOIDCClientSpec{ClientSecretRotation: tc.rotation},
			}
			stored := oidcClient.DeepCopy()
			if tc.regenAnnotation || tc.staleAnnotation {
				oidcClient.Annotations = map[string]string{"pocketid.internal/regenerate-client-secret": "true"}
			}
			if tc.regenAnnotation {
				stored.Annotations = oidcClient.Annotations
			}
			instance := &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
			}

			objs := []client.Object{instance, stored}
			if tc.secret != nil {
				objs = append(objs, tc.secret)
			}
			fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()

			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
			decision, err := r.secretRegenDecision(ctx, oidcClient, instance, secretName)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if decision.regenerate != tc.wantRegen || decision.scheduled != tc.wantScheduled {
				t.Errorf("got (regen=%v, scheduled=%v), want (regen=%v, scheduled=%v)", decision.regenerate, decision.scheduled, tc.wantRegen, tc.wantScheduled)
			}
		})
	}
}

// TestReconcileSecret_InstanceStatusWriteFailureRequeues proves the durability fix: when the
// instance aggregate write fails, ReconcileSecret returns an error so the reconcile requeues
// instead of silently leaving min-spacing blind.
func TestReconcileSecret_InstanceStatusWriteFailureRequeues(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "rot-client", Namespace: testNamespace, UID: "rot-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "rot-id"},
	}
	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "rot-client-oidc-credentials",
			Namespace:   testNamespace,
			Annotations: map[string]string{lastRotatedAtAnnotation: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)},
		},
		Data: map[string][]byte{"client_id": []byte("rot-id"), "client_secret": []byte("old-secret")},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	baseClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	// Fail only the instance status patch; let the per-client status mirror succeed.
	failing := interceptor.NewClient(baseClient, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*pocketidinternalv1alpha1.PocketIDInstance); ok {
				return fmt.Errorf("simulated instance status patch failure")
			}
			return c.Status().Patch(ctx, obj, patch, opts...)
		},
	})

	apiClient := rotationSecretClient(t)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: failing, APIReader: failing}}
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err == nil {
		t.Fatal("expected ReconcileSecret to return an error when the instance status write fails")
	}
}

// TestReconcileSecret_SelfHealsAfterLostInstanceWrite is the full round trip: a scheduled
// rotation fires but the instance aggregate write is lost (pass 1); on the next reconcile the
// secret is NOT re-rotated (interval gate) yet the aggregate self-heals from the durable
// scheduled annotation (pass 2). This proves the rotation and the aggregate recording are
// decoupled exactly as intended.
func TestReconcileSecret_SelfHealsAfterLostInstanceWrite(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "rot-client", Namespace: testNamespace, UID: "rot-uid"},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			CallbackURLs: []string{"https://example.com/cb"},
			ClientSecretRotation: &pocketidinternalv1alpha1.ClientSecretRotation{
				Enabled:  true,
				Interval: &metav1.Duration{Duration: 24 * time.Hour},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "rot-id"},
	}
	existingSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "rot-client-oidc-credentials",
			Namespace:   testNamespace,
			Annotations: map[string]string{lastRotatedAtAnnotation: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339)},
		},
		Data: map[string][]byte{"client_id": []byte("rot-id"), "client_secret": []byte("old-secret")},
	}
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	baseClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(oidcClient, existingSecret, instance).
		WithStatusSubresource(oidcClient, instance).
		Build()

	// Fail only the FIRST instance status patch; later ones succeed.
	var instancePatchCalls int
	healing := interceptor.NewClient(baseClient, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if _, ok := obj.(*pocketidinternalv1alpha1.PocketIDInstance); ok {
				instancePatchCalls++
				if instancePatchCalls == 1 {
					return fmt.Errorf("simulated instance status patch failure")
				}
			}
			return c.Status().Patch(ctx, obj, patch, opts...)
		},
	})

	// Count secret regenerations to prove pass 2 does not rotate again.
	var regenCalls int
	apiClient := clientSecretClient(t, "rotated-secret", &regenCalls)

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: healing, APIReader: healing}}

	// Pass 1: rotation fires, secret + annotations are durable, but the aggregate write is lost.
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, observedSecretFor("old-secret"), ""); err == nil {
		t.Fatal("pass 1: expected error from the lost instance status write")
	}

	secretAfter1 := &corev1.Secret{}
	if err := healing.Get(ctx, client.ObjectKey{Name: existingSecret.Name, Namespace: testNamespace}, secretAfter1); err != nil {
		t.Fatalf("pass 1: get secret: %v", err)
	}
	scheduledTS, ok := secretAfter1.Annotations[lastScheduledRotationAtAnnotation]
	if !ok {
		t.Fatal("pass 1: scheduled annotation must be durable even though the status write failed")
	}
	instanceAfter1 := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := healing.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, instanceAfter1); err != nil {
		t.Fatalf("pass 1: get instance: %v", err)
	}
	if instanceAfter1.Status.LastRotatedClientSecret != nil {
		t.Fatalf("pass 1: aggregate must stay unset after a failed write, got %v", instanceAfter1.Status.LastRotatedClientSecret)
	}

	// Pass 2: interval has not elapsed, so no re-rotation — but the aggregate heals from the annotation.
	if err := reconciler.ReconcileSecret(ctx, oidcClient, instance, apiClient, observedSecretFor("rotated-secret"), ""); err != nil {
		t.Fatalf("pass 2: unexpected error: %v", err)
	}
	if regenCalls != 1 {
		t.Errorf("expected exactly 1 secret regeneration across both passes, got %d", regenCalls)
	}
	instanceAfter2 := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := healing.Get(ctx, client.ObjectKey{Name: "test-instance", Namespace: testNamespace}, instanceAfter2); err != nil {
		t.Fatalf("pass 2: get instance: %v", err)
	}
	if instanceAfter2.Status.LastRotatedClientSecret == nil {
		t.Fatal("pass 2: aggregate must self-heal from the durable scheduled annotation")
	}
	want, _ := time.Parse(time.RFC3339, scheduledTS)
	if !instanceAfter2.Status.LastRotatedClientSecret.Time.Equal(want) {
		t.Errorf("healed aggregate %v != scheduled annotation %v", instanceAfter2.Status.LastRotatedClientSecret.Time, want)
	}
}

func newAggregationFakeClient(scheme *runtime.Scheme, objs ...client.Object) client.Client {
	return commontest.NewClientBuilder(scheme).
		WithObjects(objs...).
		Build()
}

func readyCondition() []metav1.Condition {
	return []metav1.Condition{{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		LastTransitionTime: metav1.Now(),
	}}
}

func TestAggregateAllowedUserGroupIDs_DirectOnly(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-a", Namespace: testNamespace},
		Status:     pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-a", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-1", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{{Name: "group-a"}},
		},
	}

	fc := newAggregationFakeClient(scheme, group, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 1 || ids[0] != "gid-a" {
		t.Errorf("expected [gid-a], got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_ReverseOnly(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-b", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidinternalv1alpha1.NamespacedOIDCClientReference{{Name: "client-2"}},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-b", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-2", Namespace: testNamespace},
	}

	fc := newAggregationFakeClient(scheme, group, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 1 || ids[0] != "gid-b" {
		t.Errorf("expected [gid-b], got %v", ids)
	}

	// Skipping a group with no ID yet would leave no groups and lift the restriction.
	group.Status.GroupID = ""
	reconciler.Client = newAggregationFakeClient(scheme, group, oidcClient)
	if ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil); err == nil {
		t.Errorf("expected an error for a referencing group without a GroupID, got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_Union(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	groupA := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-a", Namespace: testNamespace},
		Status:     pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-a", Conditions: readyCondition()},
	}
	groupB := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-b", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidinternalv1alpha1.NamespacedOIDCClientReference{{Name: "client-3"}},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-b", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-3", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{{Name: "group-a"}},
		},
	}

	fc := newAggregationFakeClient(scheme, groupA, groupB, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 2 {
		t.Fatalf("expected 2 IDs, got %v", ids)
	}
	idSet := map[string]bool{}
	for _, id := range ids {
		idSet[id] = true
	}
	if !idSet["gid-a"] || !idSet["gid-b"] {
		t.Errorf("expected {gid-a, gid-b}, got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_KeepsNotReadyGroupID(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-nr", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidinternalv1alpha1.NamespacedOIDCClientReference{{Name: "client-4"}},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-nr"},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-4", Namespace: testNamespace},
	}

	fc := newAggregationFakeClient(scheme, group, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 1 || ids[0] != "gid-nr" {
		t.Errorf("expected [gid-nr] (not-ready group keeps its access), got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_NilWhenNoRefs(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-5", Namespace: testNamespace},
	}

	fc := newAggregationFakeClient(scheme, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ids != nil {
		t.Errorf("expected nil when no refs from either side, got %v", ids)
	}
}

// groupLookup serves groups that have no PocketIDUserGroup in this cluster.
func groupLookup(t *testing.T, groups ...pid.UserGroupMinimalDto) *pocketid.Client {
	t.Helper()
	return fakeAPI(t, map[string]http.HandlerFunc{
		"GET /api/admin/user-groups": func(w http.ResponseWriter, r *http.Request) {
			var matches []pid.UserGroupMinimalDto
			for _, group := range groups {
				if strings.Contains(group.Name, r.URL.Query().Get("search")) {
					matches = append(matches, group)
				}
			}
			writeJSON(w, pid.PaginatedDtoUserGroupMinimalDto{Data: matches})
		},
		"GET /api/admin/user-groups/{id}": func(w http.ResponseWriter, r *http.Request) {
			for _, group := range groups {
				if group.ID == r.PathValue("id") {
					writeJSON(w, pid.UserGroupDto{ID: group.ID, Name: group.Name})
					return
				}
			}
			writeStatus(w, http.StatusNotFound, map[string]string{"code": "not_found"})
		},
	})
}

func TestAggregateAllowedUserGroupIDs_ExternalGroupNeedsNoCR(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-ext", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{GroupName: "developers"},
			},
		},
	}

	fc := newAggregationFakeClient(scheme, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}
	lookup := groupLookup(t, pid.UserGroupMinimalDto{ID: "gid-dev", Name: "developers"})

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 1 || ids[0] != "gid-dev" {
		t.Errorf("expected [gid-dev], got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_UnionsCRAndExternalRefs(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-a", Namespace: testNamespace},
		Status:     pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-a", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-mixed", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{Name: "group-a"},
				{GroupName: "developers"},
			},
		},
	}

	fc := newAggregationFakeClient(scheme, group, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}
	lookup := groupLookup(t, pid.UserGroupMinimalDto{ID: "gid-dev", Name: "developers"})

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 2 || ids[0] != "gid-a" || ids[1] != "gid-dev" {
		t.Errorf("expected sorted [gid-a gid-dev], got %v", ids)
	}
}

func TestReconcileErrorReason_DistinguishesMissingUserGroup(t *testing.T) {
	missing := fmt.Errorf("aggregate allowed user groups: %w", helpers.ErrUserGroupNotFound)
	if got := reconcileErrorReason(missing); got != "UserGroupNotFound" {
		t.Errorf("expected UserGroupNotFound, got %q", got)
	}
	if got := reconcileErrorReason(fmt.Errorf("connection refused")); got != "ReconcileError" {
		t.Errorf("expected ReconcileError, got %q", got)
	}
}

func TestAggregateAllowedUserGroupIDs_MissingGroupKeepsSentinelThroughWrapping(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-missing-ext", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{GroupName: "nope"},
			},
		},
	}

	fc := newAggregationFakeClient(scheme, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}

	_, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, groupLookup(t))
	if err == nil {
		t.Fatal("expected an error for an unresolvable group name")
	}
	// aggregate wraps once and the caller wraps again; the condition reason depends
	// on the sentinel surviving both.
	if reason := reconcileErrorReason(fmt.Errorf("aggregate allowed user groups: %w", err)); reason != "UserGroupNotFound" {
		t.Errorf("expected UserGroupNotFound through the real call chain, got %q", reason)
	}
}

func TestAggregateAllowedUserGroupIDs_DedupesSameGroupNamedThreeWays(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	group := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "devs", Namespace: testNamespace},
		Status:     pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-dev", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-dupe", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{Name: "devs"},
				{GroupName: "developers"},
				{GroupID: "gid-dev"},
			},
		},
	}

	fc := newAggregationFakeClient(scheme, group, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}
	lookup := groupLookup(t, pid.UserGroupMinimalDto{ID: "gid-dev", Name: "developers"})

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 1 || ids[0] != "gid-dev" {
		t.Errorf("expected a single [gid-dev], got %v", ids)
	}
}

func TestAggregateAllowedUserGroupIDs_UnionsExternalAndReverseRefs(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	// Reverse direction: a UserGroup CR naming this client in spec.allowedOIDCClients.
	reverse := &pocketidinternalv1alpha1.PocketIDUserGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "group-rev", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{
			AllowedOIDCClients: []pocketidinternalv1alpha1.NamespacedOIDCClientReference{{Name: "client-ext-rev"}},
		},
		Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{GroupID: "gid-rev", Conditions: readyCondition()},
	}
	oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "client-ext-rev", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			AllowedUserGroups: []pocketidinternalv1alpha1.NamespacedUserGroupReference{
				{GroupName: "developers"},
			},
		},
	}

	fc := newAggregationFakeClient(scheme, reverse, oidcClient)
	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc}}
	lookup := groupLookup(t, pid.UserGroupMinimalDto{ID: "gid-dev", Name: "developers"})

	ids, err := reconciler.aggregateAllowedUserGroupIDs(ctx, oidcClient, lookup)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(ids) != 2 || ids[0] != "gid-dev" || ids[1] != "gid-rev" {
		t.Errorf("expected sorted [gid-dev gid-rev], got %v", ids)
	}
}

func TestReconcileDelete_RemoveFinalizerWithoutDeleting(t *testing.T) {
	// Any request fails against this URL, so a delete attempt returns an error.
	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "delete-oidc-external", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{External: &pocketidinternalv1alpha1.ExternalInstanceConfig{
			URL: "https://pocket-id.invalid",
			ClientCredentials: &pocketidinternalv1alpha1.ExternalClientCredentials{
				ClientID: pocketidinternalv1alpha1.StringValue{Value: "client-id"},
				ClientSecretRef: corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "operator-client"}, Key: "client_secret",
				},
			},
		}},
		Status: pocketidinternalv1alpha1.PocketIDInstanceStatus{Version: common.MinimumSupportedPocketIDVersion},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "operator-client", Namespace: testNamespace},
		Data:       map[string][]byte{"client_secret": []byte("a-client-secret")},
	}

	for name, objects := range map[string][]client.Object{
		"no instance": nil,
		"the client the instance authenticates with": {instance, secret},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			scheme := runtime.NewScheme()
			_ = pocketidinternalv1alpha1.AddToScheme(scheme)
			_ = corev1.AddToScheme(scheme)

			resource := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{
					Name:       "delete-oidc-no-instance",
					Namespace:  testNamespace,
					Finalizers: []string{oidcClientFinalizer},
				},
				Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
					ClientID: "client-id",
				},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{},
			}

			fakeClient := commontest.NewClientBuilder(scheme).
				WithObjects(append(objects, resource)...).
				Build()

			reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient, APIReader: fakeClient}}
			_, err := reconciler.ReconcileDelete(ctx, resource)
			if err != nil {
				t.Fatalf("ReconcileDelete returned error: %v", err)
			}

			updated := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
			if err := fakeClient.Get(ctx, types.NamespacedName{Name: resource.Name, Namespace: resource.Namespace}, updated); err != nil {
				t.Fatalf("failed to get updated resource: %v", err)
			}
			if slices.Contains(updated.Finalizers, oidcClientFinalizer) {
				t.Error("expected finalizer to be removed")
			}
		})
	}
}

func TestReconcileDelete_KeepFinalizerWhenAPIClientNotReady(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "delete-oidc-instance",
			Namespace: testNamespace,
		},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}

	resource := &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "delete-oidc-api-client-error",
			Namespace:  testNamespace,
			Finalizers: []string{oidcClientFinalizer},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
			ClientID: "client-id",
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{},
	}

	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(instance, resource).
		Build()

	reconciler := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fakeClient}}
	_, err := reconciler.ReconcileDelete(ctx, resource)
	if err != nil {
		t.Fatalf("ReconcileDelete returned error: %v", err)
	}

	updated := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := fakeClient.Get(ctx, types.NamespacedName{Name: resource.Name, Namespace: resource.Namespace}, updated); err != nil {
		t.Fatalf("failed to get updated resource: %v", err)
	}
	found := slices.Contains(updated.Finalizers, oidcClientFinalizer)
	if !found {
		t.Error("expected finalizer to be kept")
	}
}

// --- SCIM unit tests ---

// fakeSCIMAPI is a Pocket-ID holding at most one SCIM service provider, recording every call.
type fakeSCIMAPI struct {
	existingProvider   *pid.SCIMServiceProviderDTO // the client's provider, if any
	storedToken        bool                        // whether existingProvider has a token
	created            *pid.SCIMServiceProviderCreateDTO
	updated            map[string]pid.SCIMServiceProviderCreateDTO // keyed by SCIM provider ID
	deleted            []string                                    // SCIM provider IDs deleted
	getProviderCallIDs []string                                    // OIDC client IDs looked up
}

func (f *fakeSCIMAPI) serve(t *testing.T) *pocketid.Client {
	t.Helper()
	return fakeAPI(t, map[string]http.HandlerFunc{
		"GET /api/admin/oidc/clients/{id}/scim-service-provider": func(w http.ResponseWriter, r *http.Request) {
			id, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(r.PathValue("id"), "~"))
			f.getProviderCallIDs = append(f.getProviderCallIDs, string(id))
			if f.existingProvider == nil {
				writeStatus(w, http.StatusNotFound, map[string]string{"code": "not_found"})
				return
			}
			writeJSON(w, f.existingProvider)
		},
		"POST /api/admin/scim/service-provider": func(w http.ResponseWriter, r *http.Request) {
			var body pid.SCIMServiceProviderCreateDTO
			decodeBody(t, r, &body)
			f.created = &body
			writeStatus(w, http.StatusCreated, pid.SCIMServiceProviderDTO{ID: "new-scim-id", Endpoint: body.Endpoint})
		},
		"PATCH /api/admin/scim/service-provider/{id}": func(w http.ResponseWriter, r *http.Request) {
			if f.existingProvider == nil || f.existingProvider.ID != r.PathValue("id") {
				writeStatus(w, http.StatusNotFound, map[string]string{"code": "not_found"})
				return
			}
			var body pid.SCIMServiceProviderCreateDTO
			decodeBody(t, r, &body)
			// Upstream refuses to send a stored token to a new endpoint unless it's given again.
			if f.storedToken && body.Endpoint != f.existingProvider.Endpoint && !body.Token.IsSpecified() {
				writeStatus(w, http.StatusBadRequest, map[string]string{"error": "Enter the token again when you change the endpoint"})
				return
			}
			if f.updated == nil {
				f.updated = make(map[string]pid.SCIMServiceProviderCreateDTO)
			}
			f.updated[r.PathValue("id")] = body
			writeJSON(w, pid.SCIMServiceProviderDTO{ID: r.PathValue("id"), Endpoint: body.Endpoint})
		},
		"DELETE /api/admin/scim/service-provider/{id}": func(w http.ResponseWriter, r *http.Request) {
			f.deleted = append(f.deleted, r.PathValue("id"))
			w.WriteHeader(http.StatusNoContent)
		},
	})
}

// newSCIMReconciler creates a Reconciler with a fake K8s client and the given objects.
func newSCIMReconciler(t *testing.T, objs ...client.Object) *Reconciler {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := pocketidinternalv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(objs...).Build()
	return &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
}

func oidcClientWithSCIM(scimSpec *pocketidinternalv1alpha1.SCIMSpec, scimProviderID string) *pocketidinternalv1alpha1.PocketIDOIDCClient {
	return &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "test-client", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			SCIM: scimSpec,
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{
			ClientID:       "oidc-client-id",
			SCIMProviderID: scimProviderID,
		},
	}
}

func TestReconcileSCIM_NoSpec_NoTrackedID_NoExisting(t *testing.T) {
	// spec.scim == nil, status.scimProviderID == "", client not yet ready (adoption path):
	// should call GetOIDCClientSCIMServiceProvider to check for stale providers, find none, no-op.
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(nil, "") // no conditions → not ready
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{existingProvider: nil}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(api.getProviderCallIDs) == 0 {
		t.Error("expected GetOIDCClientSCIMServiceProvider to be called while the client is not Ready")
	}
	if len(api.deleted) > 0 {
		t.Errorf("expected no deletions, got %v", api.deleted)
	}
}

func TestReconcileSCIM_NoSpec_NoTrackedID_SkipsCheckWhenReady(t *testing.T) {
	// spec.scim == nil, status.scimProviderID == "", client already Ready:
	// should NOT call GetOIDCClientSCIMServiceProvider — the check only runs while not Ready.
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(nil, "")
	oidcClient.Status.Conditions = []metav1.Condition{
		{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled"},
	}
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(api.getProviderCallIDs) > 0 {
		t.Errorf("expected GetOIDCClientSCIMServiceProvider to be skipped when Ready, but it was called with %v", api.getProviderCallIDs)
	}
	if len(api.deleted) > 0 {
		t.Errorf("expected no deletions, got %v", api.deleted)
	}
}

func TestReconcileSCIM_NoSpec_WithTrackedID_DeletesIt(t *testing.T) {
	// spec.scim == nil but status.scimProviderID is set → must delete
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(nil, "existing-scim-id")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(api.deleted) != 1 || api.deleted[0] != "existing-scim-id" {
		t.Errorf("expected deletion of existing-scim-id, got %v", api.deleted)
	}
	if oidcClient.Status.SCIMProviderID != "" {
		t.Errorf("expected SCIMProviderID to be cleared, got %q", oidcClient.Status.SCIMProviderID)
	}
}

func TestReconcileSCIM_NoSpec_NoTrackedID_StaleInPocketID_DeletesIt(t *testing.T) {
	// Adoption scenario: spec.scim == nil, no tracked ID, client not yet ready,
	// but pocket-id has an existing provider — should detect and delete it.
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(nil, "") // no conditions → not ready, triggers stale check
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{
		existingProvider: &pid.SCIMServiceProviderDTO{ID: "stale-scim-id", Endpoint: "https://old.example.com/scim"},
	}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(api.getProviderCallIDs) == 0 {
		t.Error("expected GetOIDCClientSCIMServiceProvider to be called to detect stale provider")
	}
	if len(api.deleted) != 1 || api.deleted[0] != "stale-scim-id" {
		t.Errorf("expected deletion of stale-scim-id, got %v", api.deleted)
	}
}

func TestReconcileSCIM_WithSpec_NoTrackedID_NoExisting_Creates(t *testing.T) {
	// spec.scim set, no tracked ID, pocket-id has nothing → create
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
	}, "")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{existingProvider: nil}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if api.created == nil {
		t.Fatal("expected CreateSCIMServiceProvider to be called")
	}
	if api.created.Endpoint != "https://scim.example.com/v2" {
		t.Errorf("expected endpoint %q, got %q", "https://scim.example.com/v2", api.created.Endpoint)
	}
	if api.created.OIDCClientID != "oidc-client-id" {
		t.Errorf("expected OIDCClientID %q, got %q", "oidc-client-id", api.created.OIDCClientID)
	}
	if oidcClient.Status.SCIMProviderID != "new-scim-id" {
		t.Errorf("expected SCIMProviderID %q, got %q", "new-scim-id", oidcClient.Status.SCIMProviderID)
	}
}

func TestReconcileSCIM_WithSpec_NoTrackedID_ExistingInPocketID_Adopts(t *testing.T) {
	// spec.scim set, no tracked ID, pocket-id already has one → adopt (update + set ID)
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
	}, "")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{
		existingProvider: &pid.SCIMServiceProviderDTO{ID: "adopt-scim-id", Endpoint: "https://old.example.com/scim"},
	}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if api.created != nil {
		t.Error("expected no create call during adoption")
	}
	if _, ok := api.updated["adopt-scim-id"]; !ok {
		t.Errorf("expected update of adopt-scim-id, updated map: %v", api.updated)
	}
	if oidcClient.Status.SCIMProviderID != "adopt-scim-id" {
		t.Errorf("expected SCIMProviderID %q, got %q", "adopt-scim-id", oidcClient.Status.SCIMProviderID)
	}
}

// A tracked provider is PUT by ID every reconcile without being looked up, and with no
// tokenSecretRef the token is cleared.
func TestReconcileSCIM_WithSpec_WithTrackedID_PatchesByID(t *testing.T) {
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{Endpoint: "https://scim.example.com/v2"}, "tracked-scim-id")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{existingProvider: &pid.SCIMServiceProviderDTO{ID: "tracked-scim-id", Endpoint: "https://scim.example.com/v2"}}

	if err := r.ReconcileSCIM(context.Background(), oidcClient, api.serve(t)); err != nil {
		t.Fatalf("ReconcileSCIM: %v", err)
	}
	body, ok := api.updated["tracked-scim-id"]
	if !ok || len(api.updated) != 1 || api.created != nil {
		t.Fatalf("expected only a PATCH of tracked-scim-id, updated %v, created %v", api.updated, api.created)
	}
	if token, err := body.Token.Get(); body.Endpoint != "https://scim.example.com/v2" || err != nil || token != "" {
		t.Errorf("expected the spec endpoint and an empty token, got %+v", body)
	}
	if len(api.getProviderCallIDs) != 0 {
		t.Errorf("expected no lookup, got %v", api.getProviderCallIDs)
	}
}

// Changing the endpoint of a provider with a stored token and no tokenSecretRef clears the token
// rather than being rejected by upstream.
func TestReconcileSCIM_EndpointChange_NoTokenRef_ClearsToken(t *testing.T) {
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{Endpoint: "https://new.example.com/v2"}, "tracked-scim-id")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{
		existingProvider: &pid.SCIMServiceProviderDTO{ID: "tracked-scim-id", Endpoint: "https://old.example.com/v2"},
		storedToken:      true,
	}

	if err := r.ReconcileSCIM(context.Background(), oidcClient, api.serve(t)); err != nil {
		t.Fatalf("ReconcileSCIM: %v", err)
	}
	if token, err := api.updated["tracked-scim-id"].Token.Get(); err != nil || token != "" {
		t.Errorf("expected an empty token, got %q (%v)", token, err)
	}
}

func TestReconcileSCIM_TrackedIDGone_Recreates(t *testing.T) {
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{Endpoint: "https://scim.example.com/v2"}, "gone-id")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{}

	if err := r.ReconcileSCIM(context.Background(), oidcClient, api.serve(t)); err != nil {
		t.Fatalf("ReconcileSCIM: %v", err)
	}
	if api.created == nil {
		t.Fatal("expected the provider to be recreated")
	}
	if oidcClient.Status.SCIMProviderID != "new-scim-id" {
		t.Errorf("expected SCIMProviderID %q, got %q", "new-scim-id", oidcClient.Status.SCIMProviderID)
	}
}

func TestReconcileSCIM_StaleStatusID_UsesCurrentID(t *testing.T) {
	// The PATCH to the stale status.SCIMProviderID 404s and the client's provider has a different
	// ID, as after deleting and re-adding SCIM in the UI. It must be adopted, not duplicated.
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
	}, "stale-id")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{
		existingProvider: &pid.SCIMServiceProviderDTO{ID: "real-id", Endpoint: "https://old.example.com/scim"},
	}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if api.created != nil {
		t.Error("expected no create call")
	}
	if _, ok := api.updated["stale-id"]; ok {
		t.Error("expected update to use current ID, not stale status ID")
	}
	if _, ok := api.updated["real-id"]; !ok {
		t.Errorf("expected update of real-id, updated map: %v", api.updated)
	}
	if oidcClient.Status.SCIMProviderID != "real-id" {
		t.Errorf("expected status.SCIMProviderID patched to %q, got %q", "real-id", oidcClient.Status.SCIMProviderID)
	}
}

func TestReconcileSCIM_TokenFromSecret(t *testing.T) {
	// spec.scim.tokenSecretRef resolves correctly from a K8s Secret
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "scim-token-secret", Namespace: testNamespace},
		Data:       map[string][]byte{"token": []byte("super-secret-token")},
	}
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
		TokenSecretRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "scim-token-secret"},
			Key:                  "token",
		},
	}, "")
	r := newSCIMReconciler(t, oidcClient, secret)
	api := &fakeSCIMAPI{existingProvider: nil}

	if err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if api.created == nil {
		t.Fatal("expected CreateSCIMServiceProvider to be called")
	}
	if got := api.created.Token.GetOrEmpty(); got != "super-secret-token" {
		t.Errorf("expected token %q, got %q", "super-secret-token", got)
	}
}

func TestReconcileSCIM_TokenFromSecret_MissingSecret_ReturnsError(t *testing.T) {
	// tokenSecretRef references a non-existent Secret → error
	ctx := context.Background()
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
		TokenSecretRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "does-not-exist"},
			Key:                  "token",
		},
	}, "")
	r := newSCIMReconciler(t, oidcClient)
	api := &fakeSCIMAPI{}

	err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t))
	if err == nil {
		t.Fatal("expected error for missing secret, got nil")
	}
}

func TestReconcileSCIM_TokenFromSecret_MissingKey_ReturnsError(t *testing.T) {
	// Secret exists but the key is absent → error
	ctx := context.Background()
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "scim-token-secret", Namespace: testNamespace},
		Data:       map[string][]byte{"other-key": []byte("value")},
	}
	oidcClient := oidcClientWithSCIM(&pocketidinternalv1alpha1.SCIMSpec{
		Endpoint: "https://scim.example.com/v2",
		TokenSecretRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "scim-token-secret"},
			Key:                  "token",
		},
	}, "")
	r := newSCIMReconciler(t, oidcClient, secret)
	api := &fakeSCIMAPI{}

	err := r.ReconcileSCIM(ctx, oidcClient, api.serve(t))
	if err == nil {
		t.Fatal("expected error for missing key, got nil")
	}
}

// TestOidcClientPredicate_ManualRotationEnqueues guards the manual-rotation trigger:
// setting the regenerate-client-secret annotation must enqueue a reconcile even though
// annotations do not bump metadata.generation. Without this the rotation would not fire
// until the next periodic resync, so a manual annotation would not "force" a rotation.
func TestOidcClientPredicate_ManualRotationEnqueues(t *testing.T) {
	pred := oidcClientPredicate()

	obj := func(gen int64, annotations map[string]string) *pocketidinternalv1alpha1.PocketIDOIDCClient {
		return &pocketidinternalv1alpha1.PocketIDOIDCClient{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "trek",
				Namespace:   testNamespace,
				Generation:  gen,
				Annotations: annotations,
			},
		}
	}

	tests := []struct {
		name     string
		old, new *pocketidinternalv1alpha1.PocketIDOIDCClient
		want     bool
	}{
		{
			name: "regenerate annotation added without a generation bump",
			old:  obj(2, nil),
			new:  obj(2, map[string]string{regenerateClientSecretAnnotation: "true"}),
			want: true,
		},
		{
			name: "spec change bumps generation",
			old:  obj(2, nil),
			new:  obj(3, nil),
			want: true,
		},
		{
			// Guards against simply dropping the predicate, which would reconcile on
			// every status write and resync (the rate-limiting the predicate prevents).
			name: "no generation or annotation change",
			old:  obj(2, map[string]string{regenerateClientSecretAnnotation: "true"}),
			new:  obj(2, map[string]string{regenerateClientSecretAnnotation: "true"}),
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pred.Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.new})
			if got != tc.want {
				t.Errorf("predicate.Update() = %v, want %v", got, tc.want)
			}
		})
	}
}

// The credentials Secret watch repairs deletes and data edits, and ignores the operator's
// creates and metadata-only updates.
func TestCredentialsSecretPredicate(t *testing.T) {
	pred := credentialsSecretPredicate()
	secret := func(data map[string][]byte, labels map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "trek-oidc-credentials", Labels: labels}, Data: data}
	}
	old := secret(map[string][]byte{"client_id": []byte("id")}, nil)

	if pred.Create(event.CreateEvent{Object: old}) {
		t.Error("Create() = true, want false")
	}
	if !pred.Delete(event.DeleteEvent{Object: old}) {
		t.Error("Delete() = false, want true")
	}
	if !pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: secret(map[string][]byte{"client_id": []byte("edited")}, nil)}) {
		t.Error("Update() with changed data = false, want true")
	}
	if pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: secret(old.Data, map[string]string{"a": "b"})}) {
		t.Error("Update() with only metadata changed = true, want false")
	}
}

// A group becoming usable wakes the clients that reference it; other group status writes don't (#103).
func TestUserGroupPredicate(t *testing.T) {
	group := func(reason string) *pocketidinternalv1alpha1.PocketIDUserGroup {
		return &pocketidinternalv1alpha1.PocketIDUserGroup{Status: pocketidinternalv1alpha1.PocketIDUserGroupStatus{
			GroupID:    "gid",
			Conditions: []metav1.Condition{{Type: "Ready", Status: metav1.ConditionFalse, Reason: reason}},
		}}
	}
	if !userGroupPredicate().Update(event.UpdateEvent{ObjectOld: group("ReconcileError"), ObjectNew: group(helpers.ReasonWaitingForOIDCClients)}) {
		t.Error("Update() for a group becoming usable = false, want true")
	}
	if userGroupPredicate().Update(event.UpdateEvent{ObjectOld: group("ReconcileError"), ObjectNew: group("APIClientError")}) {
		t.Error("Update() for a still unusable group = true, want false")
	}
}

// An instance's app URL change requeues only the OIDC clients that select it.
func TestInstanceWatch(t *testing.T) {
	inst := func(appURL string) *pocketidinternalv1alpha1.PocketIDInstance {
		return &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "pocket-id", Namespace: testNamespace, Labels: map[string]string{"env": "prod"}},
			Spec:       pocketidinternalv1alpha1.PocketIDInstanceSpec{AppURL: appURL},
		}
	}
	if !instancePredicate().Update(event.UpdateEvent{ObjectOld: inst("https://a"), ObjectNew: inst("https://b")}) {
		t.Error("Update() with a changed app URL = false, want true")
	}
	changed := inst("https://a")
	changed.Status.Version = "2.0.0"
	if instancePredicate().Update(event.UpdateEvent{ObjectOld: inst("https://a"), ObjectNew: changed}) {
		t.Error("Update() without an app URL change = true, want false")
	}

	oidcClient := func(name string, selector *metav1.LabelSelector) client.Object {
		return &pocketidinternalv1alpha1.PocketIDOIDCClient{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace},
			Spec:       pocketidinternalv1alpha1.PocketIDOIDCClientSpec{InstanceSelector: selector},
		}
	}
	r := &Reconciler{
		BaseReconciler: common.BaseReconciler{Client: fake.NewClientBuilder().WithScheme(apiAccessScheme(t)).WithObjects(
			oidcClient("default", nil),
			oidcClient("matching", &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}}),
			oidcClient("other", &metav1.LabelSelector{MatchLabels: map[string]string{"env": "dev"}}),
		).Build()},
	}

	var got []string
	for _, req := range r.requestsForInstance(context.Background(), inst("https://a")) {
		got = append(got, req.Name)
	}
	if want := []string{"default", "matching"}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}
