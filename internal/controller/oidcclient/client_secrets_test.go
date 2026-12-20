package oidcclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/helpers"
	"github.com/aclerici38/pocket-id-operator/internal/metrics"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

const storedSecretValue = "stored-secret-value"

// A v3.3+ generated secret and the prefix Pocket-ID records for it.
const (
	tokenPrefixedSecretValue  = "pid_cs_" + storedSecretValue
	tokenPrefixedSecretPrefix = "pid_cs_stor"
)

func secretWithPrefix(id, prefix string, age time.Duration) pid.ClientSecretDto {
	return pid.ClientSecretDto{
		ID:        id,
		Prefix:    prefix,
		CreatedAt: time.Now().Add(-age),
		IsActive:  true,
	}
}

// expiredSecret marks a secret Pocket-ID no longer accepts. The operator never asks for an expiry,
// so this only happens when one is set out of band.
func expiredSecret(secret pid.ClientSecretDto) pid.ClientSecretDto {
	secret.IsActive = false
	return secret
}

// observedSecretFor returns the steady-state secret set for a client whose stored credential is
// value: present, with nothing to retire.
func observedSecretFor(value string) []pid.ClientSecretDto {
	return []pid.ClientSecretDto{{
		ID:        "existing-" + value,
		Prefix:    pocketid.SecretPrefix(value),
		CreatedAt: time.Now().Add(-24 * time.Hour),
		IsActive:  true,
	}}
}

func TestResolveClientSecret(t *testing.T) {
	prefix := pocketid.SecretPrefix(storedSecretValue)
	if prefix != "stor" {
		t.Fatalf("unexpected prefix %q", prefix)
	}

	tests := []struct {
		name    string
		stored  string
		secrets []pid.ClientSecretDto
		wantID  string
	}{
		{
			name:    "matches the secret carrying the stored value's prefix",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "abcd", 0), secretWithPrefix("ours", prefix, 0)},
			wantID:  "ours",
		},
		{
			name:    "matches a token-prefixed value by the characters after the token prefix",
			stored:  tokenPrefixedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "pid_cs_abcd", 0), secretWithPrefix("ours", tokenPrefixedSecretPrefix, 0)},
			wantID:  "ours",
		},
		{
			name:    "matches a token-prefixed value recorded by a Pocket-ID before v3.3",
			stored:  tokenPrefixedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("ours", "pid_", 0)},
			wantID:  "ours",
		},
		{
			name:   "prefers the token-prefixed match over a pid_ prefix recorded before v3.3",
			stored: tokenPrefixedSecretValue,
			secrets: []pid.ClientSecretDto{
				secretWithPrefix("legacy", "pid_", time.Hour), secretWithPrefix("ours", tokenPrefixedSecretPrefix, 0),
			},
			wantID: "ours",
		},
		{
			name:   "refuses to guess between colliding token-prefixed prefixes beside a shorter one",
			stored: tokenPrefixedSecretValue,
			secrets: []pid.ClientSecretDto{
				secretWithPrefix("legacy", "pid_", time.Hour),
				secretWithPrefix("a", tokenPrefixedSecretPrefix, 0), secretWithPrefix("b", tokenPrefixedSecretPrefix, 0),
			},
			wantID: "",
		},
		{
			name:    "adopts the lone prefixless secret left by the upgrade",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("migrated", "", time.Hour)},
			wantID:  "migrated",
		},
		{
			name:    "adopts the migrated secret even beside one an admin added",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("migrated", "", time.Hour), secretWithPrefix("admin", "zzzz", 0)},
			wantID:  "migrated",
		},
		{
			name:    "refuses to guess between colliding prefixes",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("a", prefix, 0), secretWithPrefix("b", prefix, 0)},
			wantID:  "",
		},
		{
			name:    "ignores an expired secret that shares the prefix",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{expiredSecret(secretWithPrefix("stale", prefix, time.Hour)), secretWithPrefix("ours", prefix, 0)},
			wantID:  "ours",
		},
		{
			name:    "reports nothing when the only match expired",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{expiredSecret(secretWithPrefix("ours", prefix, time.Hour))},
			wantID:  "",
		},
		{
			name:    "reports nothing when the stored value matches none",
			stored:  storedSecretValue,
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "abcd", 0)},
			wantID:  "",
		},
		{
			name:    "reports nothing without a stored value",
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "abcd", 0)},
			wantID:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveClientSecret(tt.stored, tt.secrets)
			switch {
			case tt.wantID == "" && got != nil:
				t.Fatalf("expected no match, got %q", got.ID)
			case tt.wantID != "" && got == nil:
				t.Fatalf("expected %q, got no match", tt.wantID)
			case tt.wantID != "" && got.ID != tt.wantID:
				t.Fatalf("expected %q, got %q", tt.wantID, got.ID)
			}
		})
	}
}

// clientSecretPresent decides whether a credential needs replacing, so it must tolerate the
// ambiguity resolveClientSecret refuses: a value that cannot be pinned to one secret is still a
// value that works, and replacing it would mint another secret on every reconcile.
func TestClientSecretPresent(t *testing.T) {
	prefix := pocketid.SecretPrefix(storedSecretValue)

	tests := []struct {
		name    string
		secrets []pid.ClientSecretDto
		want    bool
	}{
		{
			name:    "present when a secret carries the prefix",
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "abcd", 0), secretWithPrefix("ours", prefix, 0)},
			want:    true,
		},
		{
			name:    "present when secrets share the prefix and none can be singled out",
			secrets: []pid.ClientSecretDto{secretWithPrefix("a", prefix, 0), secretWithPrefix("b", prefix, 0)},
			want:    true,
		},
		{
			name:    "present when a prefixless secret could still be it",
			secrets: []pid.ClientSecretDto{secretWithPrefix("migrated", "", time.Hour)},
			want:    true,
		},
		{
			name:    "absent once the matching secret expires",
			secrets: []pid.ClientSecretDto{expiredSecret(secretWithPrefix("ours", prefix, time.Hour))},
			want:    false,
		},
		{
			name:    "absent when nothing matches",
			secrets: []pid.ClientSecretDto{secretWithPrefix("other", "abcd", 0)},
			want:    false,
		},
		{
			name:    "absent when the client holds no secrets",
			secrets: nil,
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clientSecretPresent(storedSecretValue, tt.secrets); got != tt.want {
				t.Fatalf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

// retentionFakeClient builds the cluster the retention tests reconcile against.
func retentionFakeClient(t *testing.T, objs ...client.Object) client.WithWatch {
	t.Helper()
	s := runtime.NewScheme()
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatalf("add corev1 scheme: %v", err)
	}
	if err := pocketidinternalv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("add pocketid scheme: %v", err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(objs...).Build()
}

// retentionReconciler builds a reconciler whose client status the retention step can patch.
func retentionReconciler(t *testing.T, objs ...client.Object) *Reconciler {
	t.Helper()
	fc := retentionFakeClient(t, objs...)
	return &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
}

func retentionClient(overlap *metav1.Duration) *pocketidinternalv1alpha1.PocketIDOIDCClient {
	return &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{Name: "my-client", Namespace: testNamespace},
		Spec:       pocketidinternalv1alpha1.PocketIDOIDCClientSpec{ClientSecretOverlap: overlap},
		Status:     pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "client-123"},
	}
}

func TestReconcileClientSecretRetention_RetiresEverythingElse(t *testing.T) {
	oidcClient := retentionClient(nil)
	r := retentionReconciler(t, oidcClient)
	prefix := pocketid.SecretPrefix(storedSecretValue)
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{
		secretWithPrefix("old", "aaaa", 30*24*time.Hour),
		secretWithPrefix("older", "bbbb", 60*24*time.Hour),
		secretWithPrefix("ours", prefix, 0),
	}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}

	// Oldest first, so a run cut short leaves the newest superseded secret alive longest.
	if len(api.deleted) != 2 || api.deleted[0] != "older" || api.deleted[1] != "old" {
		t.Fatalf("expected older then old to be retired, got %v", api.deleted)
	}
}

func TestReconcileClientSecretRetention_HoldsSupersededSecretForOverlap(t *testing.T) {
	oidcClient := retentionClient(&metav1.Duration{Duration: time.Hour})
	r := retentionReconciler(t, oidcClient)
	prefix := pocketid.SecretPrefix(storedSecretValue)
	// The replacement is 10 minutes old, so the hour of overlap has not run out.
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{
		secretWithPrefix("superseded", "aaaa", 30*24*time.Hour),
		secretWithPrefix("ours", prefix, 10*time.Minute),
	}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if len(api.deleted) != 0 {
		t.Fatalf("expected the superseded secret to be held for the overlap, retired %v", api.deleted)
	}

	// Once the replacement is older than the overlap, the secret it superseded goes.
	api.secrets[1] = secretWithPrefix("ours", prefix, 90*time.Minute)
	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention after overlap: %v", err)
	}
	if len(api.deleted) != 1 || api.deleted[0] != "superseded" {
		t.Fatalf("expected the superseded secret to be retired once the overlap elapsed, got %v", api.deleted)
	}
}

// A pre-v3.3 pid_ prefix also matches the token-prefixed value; the longer match must still win.
func TestReconcileClientSecretRetention_RetiresAPidPrefixedSecretAfterTheOverlap(t *testing.T) {
	oidcClient := retentionClient(&metav1.Duration{Duration: time.Hour})
	r := retentionReconciler(t, oidcClient)
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{
		secretWithPrefix("legacy", "pid_", 30*24*time.Hour),
		secretWithPrefix("ours", tokenPrefixedSecretPrefix, 90*time.Minute),
	}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, tokenPrefixedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if !slices.Equal(api.deleted, []string{"legacy"}) {
		t.Fatalf("expected the pid_-prefixed secret to be retired once the overlap elapsed, got %v", api.deleted)
	}
}

// Measuring from the age of the retired secret instead would make any rotation interval longer
// than the overlap retire immediately.
func TestReconcileClientSecretRetention_OverlapMeasuredFromReplacement(t *testing.T) {
	oidcClient := retentionClient(&metav1.Duration{Duration: time.Hour})
	r := retentionReconciler(t, oidcClient)
	prefix := pocketid.SecretPrefix(storedSecretValue)
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{
		secretWithPrefix("superseded", "aaaa", 30*24*time.Hour),
		secretWithPrefix("ours", prefix, time.Minute),
	}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if len(api.deleted) != 0 {
		t.Fatalf("a 30-day-old superseded secret must still get the full overlap, retired %v", api.deleted)
	}
}

func TestReconcileClientSecretRetention_LeavesSecretsAloneWhenUnidentifiable(t *testing.T) {
	oidcClient := retentionClient(nil)
	r := retentionReconciler(t, oidcClient)
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{
		secretWithPrefix("a", "aaaa", time.Hour),
		secretWithPrefix("b", "bbbb", time.Hour),
	}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if len(api.deleted) != 0 {
		t.Fatalf("expected nothing retired when the stored value matches no secret, got %v", api.deleted)
	}
}

// The adopted client whose secret is managed outside the operator: nothing to protect, so its
// secrets are left alone.
func TestReconcileClientSecretRetention_NoStoredValueRetiresNothing(t *testing.T) {
	oidcClient := retentionClient(nil)
	r := retentionReconciler(t, oidcClient)
	api := &fakeSecretServer{secrets: []pid.ClientSecretDto{secretWithPrefix("external", "aaaa", time.Hour)}}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, ""); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if len(api.deleted) != 0 || len(api.calls) != 0 {
		t.Fatalf("expected no writes without a stored value, deleted %v", api.deleted)
	}
}

// Creating a secret is the one moment the operator knows which one is its own, so a mint is taken
// at its word. Here the prefix points at both and status still names the secret being replaced, so
// matching by prefix would retire the credential just stored.
func TestReconcileClientSecretRetention_TrustsTheMintedSecret(t *testing.T) {
	oidcClient := retentionClient(nil)
	r := retentionReconciler(t, oidcClient)
	prefix := pocketid.SecretPrefix(storedSecretValue)
	observed := []pid.ClientSecretDto{secretWithPrefix("superseded", prefix, time.Hour)}
	minted := secretWithPrefix("replacement", prefix, 0)
	api := &fakeSecretServer{secrets: append(slices.Clone(observed), minted)}

	if err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), observed, &minted, storedSecretValue); err != nil {
		t.Fatalf("reconcileClientSecretRetention: %v", err)
	}
	if len(api.deleted) != 1 || api.deleted[0] != "superseded" {
		t.Fatalf("expected only the superseded secret to be retired, got %v", api.deleted)
	}
}

// The prefix is the only handle a later reconcile has on which secret is which, so a mint that
// collides with a secret already held would leave the client with two working secrets and no way to
// tell them apart. It is thrown away and replaced instead.
func TestMintClientSecret(t *testing.T) {
	prefix := pocketid.SecretPrefix(storedSecretValue)

	t.Run("keeps a mint whose prefix is free", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		api := &fakeSecretServer{secrets: []pid.ClientSecretDto{secretWithPrefix("ours", prefix, time.Hour)}}

		created, value, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets)
		if err != nil {
			t.Fatalf("mintClientSecret: %v", err)
		}
		if len(api.calls) != 1 {
			t.Fatalf("expected a single create, got %d", len(api.calls))
		}
		if len(api.deleted) != 0 {
			t.Fatalf("expected nothing discarded, got %v", api.deleted)
		}
		if created.ID == "" || value == "" {
			t.Fatalf("expected the created secret and its value, got %+v / %q", created, value)
		}
	})

	t.Run("discards a colliding mint and takes the next", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		// The first generated value shares the held secret's prefix; the second does not.
		api := &fakeSecretServer{
			generated: []string{storedSecretValue + "-collides", "zzzz-distinct-value"},
			secrets:   []pid.ClientSecretDto{secretWithPrefix("held", prefix, time.Hour)},
		}

		created, value, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets)
		if err != nil {
			t.Fatalf("mintClientSecret: %v", err)
		}
		if len(api.calls) != 2 {
			t.Fatalf("expected the colliding mint to be retried, got %d creates", len(api.calls))
		}
		if len(api.deleted) != 1 || api.deleted[0] != "created-1" {
			t.Fatalf("expected the colliding secret to be discarded, got %v", api.deleted)
		}
		if value != "zzzz-distinct-value" || created.ID != "created-2" {
			t.Fatalf("expected the second mint to be returned, got %+v / %q", created, value)
		}
		// What is left behind is what a later reconcile has to work from.
		if resolveClientSecret(value, api.secrets) == nil {
			t.Fatal("the surviving set must be resolvable from the value that was kept")
		}
	})

	// An expired secret cannot be mistaken for the live credential, so its prefix is not taken.
	t.Run("ignores a collision with an expired secret", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		api := &fakeSecretServer{
			generated: []string{storedSecretValue + "-collides"},
			secrets:   []pid.ClientSecretDto{expiredSecret(secretWithPrefix("stale", prefix, time.Hour))},
		}

		if _, _, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets); err != nil {
			t.Fatalf("mintClientSecret: %v", err)
		}
		if len(api.calls) != 1 {
			t.Fatalf("expected no retry against an expired secret, got %d creates", len(api.calls))
		}
	})

	t.Run("adopts the secret Pocket-ID generated with a new client", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		generated := secretWithPrefix("generated", prefix, time.Hour)
		r.pendingInitialMint = map[types.NamespacedName]*pid.ClientSecretCreatedDto{
			client.ObjectKeyFromObject(oidcClient): createdSecret(generated, storedSecretValue),
		}
		api := &fakeSecretServer{secrets: []pid.ClientSecretDto{generated}}

		created, value, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets)
		if err != nil {
			t.Fatalf("mintClientSecret: %v", err)
		}
		if len(api.calls) != 0 {
			t.Fatalf("expected no create, got %d", len(api.calls))
		}
		if created.ID != "generated" || value != storedSecretValue {
			t.Fatalf("expected the generated secret, got %+v / %q", created, value)
		}
	})

	t.Run("mints when the generated secret is gone", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		r.pendingInitialMint = map[types.NamespacedName]*pid.ClientSecretCreatedDto{
			client.ObjectKeyFromObject(oidcClient): createdSecret(secretWithPrefix("generated", prefix, time.Hour), storedSecretValue),
		}
		api := &fakeSecretServer{}

		if _, _, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), nil); err != nil {
			t.Fatalf("mintClientSecret: %v", err)
		}
		if len(api.calls) != 1 {
			t.Fatalf("expected a single create, got %d", len(api.calls))
		}
	})

	t.Run("propagates a failed create", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		api := &fakeSecretServer{err: errors.New("pocket-id unavailable")}

		if _, _, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), nil); err == nil {
			t.Fatal("expected the create failure to propagate")
		}
	})

	// A collider that cannot be discarded would be left behind to cause the ambiguity the retry
	// exists to prevent, so the caller has to hear about it rather than carry on to a second mint.
	t.Run("stops when a collider cannot be discarded", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		api := &fakeSecretServer{
			deleteErr: errors.New("pocket-id unavailable"),
			generated: []string{storedSecretValue + "-collides", "zzzz-distinct-value"},
			secrets:   []pid.ClientSecretDto{secretWithPrefix("held", prefix, time.Hour)},
		}

		if _, _, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets); err == nil {
			t.Fatal("expected the failed discard to be reported")
		}
		if len(api.calls) != 1 {
			t.Fatalf("expected no second mint after a failed discard, got %d", len(api.calls))
		}
	})

	t.Run("gives up rather than minting forever", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		api := &fakeSecretServer{
			generated: []string{storedSecretValue + "-1", storedSecretValue + "-2", storedSecretValue + "-3", storedSecretValue + "-4"},
			secrets:   []pid.ClientSecretDto{secretWithPrefix("held", prefix, time.Hour)},
		}

		if _, _, err := r.mintClientSecret(context.Background(), oidcClient, api.serve(t), api.secrets); err == nil {
			t.Fatal("expected mintClientSecret to give up")
		}
		if len(api.calls) != maxClientSecretMintAttempts {
			t.Fatalf("expected %d attempts, got %d", maxClientSecretMintAttempts, len(api.calls))
		}
		if len(api.deleted) != maxClientSecretMintAttempts {
			t.Fatalf("expected every discarded attempt to be cleaned up, got %v", api.deleted)
		}
	})
}

// A retirement that cannot be completed has to surface. The credential is already stored by this
// point, so the client keeps working and the reconcile retries — but silently swallowing it would
// let a client drift up to Pocket-ID's cap with nothing to show why.
func TestReconcileClientSecretRetention_SurfacesAFailedRetirement(t *testing.T) {
	oidcClient := retentionClient(nil)
	r := retentionReconciler(t, oidcClient)
	prefix := pocketid.SecretPrefix(storedSecretValue)
	api := &fakeSecretServer{
		deleteErr: errors.New("pocket-id unavailable"),
		secrets: []pid.ClientSecretDto{
			secretWithPrefix("old", "aaaa", 30*24*time.Hour),
			secretWithPrefix("older", "bbbb", 60*24*time.Hour),
			secretWithPrefix("ours", prefix, 0),
		},
	}

	err := r.reconcileClientSecretRetention(context.Background(), oidcClient, api.serve(t), api.secrets, nil, storedSecretValue)
	if err == nil {
		t.Fatal("expected the failed retirement to be reported")
	}
	if !strings.Contains(err.Error(), "older") {
		t.Fatalf("expected the error to name the secret that could not be retired, got %v", err)
	}
}

// The reason label is what tells an early cap-driven retirement apart from an overlap elapsing, so
// the values here are the ones documented for the metric.
func TestDeleteClientSecrets_CountsRetirementsByReason(t *testing.T) {
	oidcClient := retentionClient(nil)
	oidcClient.Name = "retired-counter"
	r := retentionReconciler(t, oidcClient)
	api := &fakeSecretServer{}
	before := testutil.ToFloat64(
		metrics.OIDCClientSecretsRetired.WithLabelValues(testNamespace, oidcClient.Name, "superseded"))

	secrets := []pid.ClientSecretDto{secretWithPrefix("a", "aaaa", time.Hour), secretWithPrefix("b", "bbbb", 0)}
	if err := r.deleteClientSecrets(context.Background(), oidcClient, api.serve(t), secrets, "superseded"); err != nil {
		t.Fatalf("deleteClientSecrets: %v", err)
	}

	got := testutil.ToFloat64(
		metrics.OIDCClientSecretsRetired.WithLabelValues(testNamespace, oidcClient.Name, "superseded"))
	if got-before != 2 {
		t.Fatalf("expected both retirements counted, got %v", got-before)
	}
}

func TestMakeRoomForClientSecret(t *testing.T) {
	prefix := pocketid.SecretPrefix(storedSecretValue)

	atCap := func() []pid.ClientSecretDto {
		secrets := []pid.ClientSecretDto{secretWithPrefix("ours", prefix, 0)}
		for i := range pocketid.MaxOIDCClientSecrets - 1 {
			secrets = append(secrets, secretWithPrefix("stale-"+string(rune('a'+i)), "aaaa", time.Duration(i+1)*time.Hour))
		}
		return secrets
	}

	t.Run("retires the oldest superseded secret to make room", func(t *testing.T) {
		oidcClient := retentionClient(&metav1.Duration{Duration: time.Hour})
		r := retentionReconciler(t, oidcClient)
		secrets := atCap()
		api := &fakeSecretServer{secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, false, secrets); err != nil {
			t.Fatalf("makeRoomForClientSecret: %v", err)
		}
		// One is enough to get under the cap, and the overlap does not protect a secret that
		// would otherwise block the replacement outright.
		if len(api.deleted) != 1 {
			t.Fatalf("expected exactly one retirement, got %v", api.deleted)
		}
		if api.deleted[0] == "ours" {
			t.Fatal("the live credential must survive, since the create that follows may fail")
		}
	})

	// Freeing a slot means deleting a secret before its replacement exists, so a candidate for the
	// stored credential is never eligible — one of them is the value the cluster is using, and a
	// failed create would leave it revoked with nothing to fall back on.
	t.Run("refuses when no secret can be ruled out", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		secrets := make([]pid.ClientSecretDto, 0, pocketid.MaxOIDCClientSecrets)
		for i := range pocketid.MaxOIDCClientSecrets {
			secrets = append(secrets, secretWithPrefix("collides-"+string(rune('a'+i)), prefix, time.Duration(i)*time.Hour))
		}
		api := &fakeSecretServer{secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, false, secrets); err == nil {
			t.Fatal("expected an error when every secret could be the one in use")
		}
		if len(api.deleted) != 0 {
			t.Fatalf("expected nothing retired when no secret can be ruled out, got %v", api.deleted)
		}
	})

	// The create that follows would be rejected anyway, but the point is that the caller never
	// reaches it: a mint attempted at the cap burns nothing and reports nothing useful.
	t.Run("propagates a retirement that fails", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		secrets := atCap()
		api := &fakeSecretServer{deleteErr: errors.New("pocket-id unavailable"), secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, false, secrets); err == nil {
			t.Fatal("expected the failed retirement to stop the caller before it mints")
		}
	})

	// The point of the ordering: freeing a slot must not cost the credential in use when anything
	// else could go instead.
	t.Run("prefers a secret that cannot be the credential", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		// The oldest secret is a candidate, so an oldest-first rule alone would take it.
		secrets := []pid.ClientSecretDto{secretWithPrefix("in-use", prefix, 90*24*time.Hour)}
		for i := range pocketid.MaxOIDCClientSecrets - 1 {
			secrets = append(secrets, secretWithPrefix("other-"+string(rune('a'+i)), "aaaa", time.Duration(i)*time.Hour))
		}
		api := &fakeSecretServer{secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, true, secrets); err != nil {
			t.Fatalf("makeRoomForClientSecret: %v", err)
		}
		if slices.Contains(api.deleted, "in-use") {
			t.Fatalf("the credential in use must not be retired while anything else could be, got %v", api.deleted)
		}
	})

	// Only reachable once nothing can be ruled out, and only for a value the caller can push back.
	t.Run("retires a candidate as a last resort when the value can be restored", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		secrets := make([]pid.ClientSecretDto, 0, pocketid.MaxOIDCClientSecrets)
		for i := range pocketid.MaxOIDCClientSecrets {
			secrets = append(secrets, secretWithPrefix("collides-"+string(rune('a'+i)), prefix, time.Duration(i)*time.Hour))
		}
		api := &fakeSecretServer{secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, true, secrets); err != nil {
			t.Fatalf("makeRoomForClientSecret: %v", err)
		}
		if len(api.deleted) != 1 || api.deleted[0] != "collides-t" {
			t.Fatalf("expected the oldest candidate retired, got %v", api.deleted)
		}
	})

	t.Run("does nothing below the cap", func(t *testing.T) {
		oidcClient := retentionClient(nil)
		r := retentionReconciler(t, oidcClient)
		secrets := []pid.ClientSecretDto{secretWithPrefix("ours", prefix, 0)}
		api := &fakeSecretServer{secrets: secrets}

		if err := r.makeRoomForClientSecret(context.Background(), oidcClient, api.serve(t), storedSecretValue, false, secrets); err != nil {
			t.Fatalf("makeRoomForClientSecret: %v", err)
		}
		if len(api.deleted) != 0 {
			t.Fatalf("expected no retirement below the cap, got %v", api.deleted)
		}
	})
}

// retentionInstance is the minimum ReconcileSecret needs to build the credentials Secret.
func retentionInstance() *pocketidinternalv1alpha1.PocketIDInstance {
	return &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "test-instance", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			AppURL:        "http://test.example.com",
			EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		},
	}
}

// credentialsSecret is the Secret a client that has already been reconciled once would have.
func credentialsSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "my-client-oidc-credentials", Namespace: testNamespace},
		Data:       map[string][]byte{"client_id": []byte("client-123"), "client_secret": []byte(storedSecretValue)},
	}
}

// Upgrading to v2.14.0 moves each client's single secret into the new set under an ID the operator
// has never seen. Treating that as a missing credential would rotate every confidential client in
// the cluster the moment the operator rolls out, bypassing every rotation gate.
func TestReconcileSecret_AdoptsMigratedSecretWithoutRotating(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	existing := credentialsSecret()
	r := retentionReconciler(t, oidcClient, instance, existing)

	creates := 0
	apiClient := clientSecretClient(t, "must-not-be-minted", &creates)

	// The migrated secret is the one Pocket-ID carried over, so it has no prefix to match on.
	observed := []pid.ClientSecretDto{secretWithPrefix("migrated", "", 90*24*time.Hour)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 0 {
		t.Fatalf("expected no secret to be minted on the first reconcile after the upgrade, got %d", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(existing), stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != storedSecretValue {
		t.Fatalf("expected the existing credential to be kept, got %q", got)
	}
	if _, ok := stored.Annotations[lastRotatedAtAnnotation]; ok {
		t.Error("adoption must not record a rotation")
	}
}

// A stored v3.3 token-prefixed secret is matched and not rotated.
func TestReconcileSecret_KeepsATokenPrefixedSecret(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	existing := credentialsSecret()
	existing.Data["client_secret"] = []byte(tokenPrefixedSecretValue)
	r := retentionReconciler(t, oidcClient, instance, existing)

	creates := 0
	apiClient := clientSecretClient(t, "must-not-be-minted", &creates)

	observed := []pid.ClientSecretDto{secretWithPrefix("ours", tokenPrefixedSecretPrefix, time.Hour)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 0 {
		t.Fatalf("expected the token-prefixed credential to be kept, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(existing), stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != tokenPrefixedSecretValue {
		t.Fatalf("expected the existing credential to be kept, got %q", got)
	}
}

// Renaming spec.secret.name moves the credential rather than minting one, which would revoke the
// secret apps still use.
func TestReconcileSecret_RenameCarriesTheCredentialOver(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	oidcClient.UID = "client-uid"
	oidcClient.Spec.Secret = &pocketidinternalv1alpha1.OIDCClientSecretSpec{Name: "renamed"}
	instance := retentionInstance()
	old := credentialsSecret()
	old.Labels = common.ManagedByLabels(nil)
	old.Annotations = map[string]string{lastRotatedAtAnnotation: "2026-01-01T00:00:00Z"}
	old.OwnerReferences = []metav1.OwnerReference{*metav1.NewControllerRef(oidcClient, pocketidinternalv1alpha1.GroupVersion.WithKind("PocketIDOIDCClient"))}
	r := retentionReconciler(t, oidcClient, instance, old)

	creates := 0
	apiClient := clientSecretClient(t, "must-not-be-minted", &creates)

	observed := []pid.ClientSecretDto{secretWithPrefix("ours", pocketid.SecretPrefix(storedSecretValue), time.Hour)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 0 {
		t.Fatalf("expected no secret to be minted for a rename, got %d", creates)
	}

	renamed := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "renamed", Namespace: testNamespace}, renamed); err != nil {
		t.Fatalf("get renamed secret: %v", err)
	}
	if got := string(renamed.Data["client_secret"]); got != storedSecretValue {
		t.Fatalf("expected the credential to be carried over, got %q", got)
	}
	if got := renamed.Annotations[lastRotatedAtAnnotation]; got != "2026-01-01T00:00:00Z" {
		t.Errorf("expected the rotation timestamp to be carried over, got %q", got)
	}
	if err := r.Get(ctx, client.ObjectKeyFromObject(old), &corev1.Secret{}); !apierrors.IsNotFound(err) {
		t.Errorf("expected the old secret to be deleted, got %v", err)
	}
}

// A stored value matching none of the client's secrets authenticates nothing, so it is replaced
// even with no rotation scheduled.
func TestReconcileSecret_MintsWhenStoredSecretNoLongerExists(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	creates := 0
	apiClient := clientSecretClient(t, "minted-secret", &creates)

	observed := []pid.ClientSecretDto{secretWithPrefix("someone-elses", "zzzz", time.Hour)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 1 {
		t.Fatalf("expected the missing credential to be replaced once, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != "minted-secret" {
		t.Fatalf("expected the replacement to be stored, got %q", got)
	}
}

// The self-heal asks whether the stored value is still present, not which secret it is. Two
// secrets sharing its prefix cannot be told apart, but one of them works — replacing it would mint
// a secret every reconcile, forever, and walk the client into Pocket-ID's cap.
func TestReconcileSecret_KeepsAnAmbiguousButPresentSecret(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	creates := 0
	apiClient := clientSecretClient(t, "must-not-be-minted", &creates)

	prefix := pocketid.SecretPrefix(storedSecretValue)
	observed := []pid.ClientSecretDto{secretWithPrefix("a", prefix, time.Hour), secretWithPrefix("b", prefix, 0)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 0 {
		t.Fatalf("expected a present credential to be kept, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != storedSecretValue {
		t.Fatalf("expected the existing credential to be kept, got %q", got)
	}
}

// An expiry set out of band leaves a secret Pocket-ID rejects. It still occupies a slot and still
// carries the stored value's prefix, so nothing but its active flag says the client is broken.
func TestReconcileSecret_MintsWhenTheStoredSecretExpired(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	creates := 0
	apiClient := clientSecretClient(t, "minted-secret", &creates)

	observed := []pid.ClientSecretDto{expiredSecret(secretWithPrefix("ours", pocketid.SecretPrefix(storedSecretValue), time.Hour))}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 1 {
		t.Fatalf("expected the expired credential to be replaced once, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != "minted-secret" {
		t.Fatalf("expected the replacement to be stored, got %q", got)
	}
}

// mintSequenceClient talks to a fake Pocket-ID where the OIDC client already holds existingID,
// handing out mints in the given order so a test can decide which of them collide with prefix.
func mintSequenceClient(t *testing.T, existingID, prefix string, mints []string, deleted *[]string) *pocketid.Client {
	t.Helper()
	var mu sync.Mutex
	ids := []string{existingID}
	return pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPost:
			if len(mints) == 0 {
				t.Errorf("unexpected create: the server ran out of values to mint")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var minted string
			minted, mints = mints[0], mints[1:]
			ids = append(ids, "created-"+minted)
			writeCreatedClientSecret(w, minted)
		case http.MethodDelete:
			id := path.Base(r.URL.Path)
			*deleted = append(*deleted, id)
			ids = slices.DeleteFunc(ids, func(existing string) bool { return existing == id })
			w.WriteHeader(http.StatusNoContent)
		default:
			entries := make([]string, 0, len(ids))
			for _, id := range ids {
				entries = append(entries, fmt.Sprintf(`{"id":%q,"prefix":%q,"isActive":true}`, id, prefix))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(entries, ","))
		}
	}))
}

// The credential and any record of which Pocket-ID secret holds it cannot be written atomically,
// so a reconcile that mints a secret and then fails to store it must leave the client working. The
// replacement shares the prefix of the secret in use, so nothing distinguishes them afterwards —
// retirement has to decline instead of guessing, or it would delete the credential still in the
// Secret and the surviving prefix would make the loss undetectable.
func TestReconcileSecret_KeepsWorkingCredentialAfterAnUnstoredMint(t *testing.T) {
	ctx := context.Background()
	prefix := pocketid.SecretPrefix(storedSecretValue)

	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	// The set a reconcile leaves behind when it mints and then fails before the Secret write: the
	// credential the cluster still holds, plus an orphan sharing its prefix.
	var deleted []string
	apiClient := mintSequenceClient(t, "in-use", prefix, []string{"unreachable"}, &deleted)

	observed := []pid.ClientSecretDto{
		secretWithPrefix("in-use", prefix, 24*time.Hour),
		secretWithPrefix("orphan", prefix, time.Minute),
	}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("expected an indistinguishable pair to be left alone, retired %v", deleted)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != storedSecretValue {
		t.Fatalf("expected the working credential to be kept, got %q", got)
	}
}

// A mint the failed Secret write didn't store is discarded, so a write that keeps failing cannot
// walk the client into Pocket-ID's cap, where making room would retire the credential in use. A
// write that landed despite its error keeps the mint.
func TestReconcileSecret_DiscardsAMintTheSecretWriteDidNotStore(t *testing.T) {
	for _, tc := range []struct {
		name        string
		landed      bool
		wantDeleted []string
	}{
		{name: "not stored", wantDeleted: []string{"created-zzzz-secret-replacement"}},
		{name: "stored", landed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			oidcClient := retentionClient(nil)
			oidcClient.Annotations = map[string]string{regenerateClientSecretAnnotation: "true"}
			instance := retentionInstance()
			fc := retentionFakeClient(t, oidcClient, instance, credentialsSecret())
			failing := interceptor.NewClient(fc, interceptor.Funcs{
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					if _, ok := obj.(*corev1.Secret); !ok {
						return c.Update(ctx, obj, opts...)
					}
					if tc.landed {
						if err := c.Update(ctx, obj, opts...); err != nil {
							return err
						}
					}
					return apierrors.NewInternalError(errors.New("webhook unavailable"))
				},
			})
			r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: failing, APIReader: failing}}

			prefix := pocketid.SecretPrefix(storedSecretValue)
			var deleted []string
			apiClient := mintSequenceClient(t, "in-use", prefix, []string{"zzzz-secret-replacement"}, &deleted)

			observed := []pid.ClientSecretDto{secretWithPrefix("in-use", prefix, time.Hour)}
			if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err == nil {
				t.Fatal("expected the failed Secret write to fail the reconcile")
			}
			if !slices.Equal(deleted, tc.wantDeleted) {
				t.Fatalf("deleted = %v, want %v", deleted, tc.wantDeleted)
			}
		})
	}
}

// A rotation whose replacement happens to share the superseded secret's prefix takes another,
// leaving the client with one working secret and a set the next reconcile can still read.
func TestReconcileSecret_RotationRetriesACollidingMint(t *testing.T) {
	ctx := context.Background()
	const (
		collidingValue = "stored-secret-replacement" // shares storedSecretValue's prefix
		distinctValue  = "zzzz-secret-replacement"
	)

	oidcClient := retentionClient(nil)
	oidcClient.Annotations = map[string]string{regenerateClientSecretAnnotation: "true"}
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	prefix := pocketid.SecretPrefix(storedSecretValue)
	var deleted []string
	apiClient := mintSequenceClient(t, "superseded", prefix, []string{collidingValue, distinctValue}, &deleted)

	observed := []pid.ClientSecretDto{secretWithPrefix("superseded", prefix, time.Hour)}
	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, observed, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}

	// The colliding mint goes first, then the secret it replaced; nothing else is left.
	if !slices.Equal(deleted, []string{"created-" + collidingValue, "superseded"}) {
		t.Fatalf("expected the colliding mint and the superseded secret to be retired, got %v", deleted)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != distinctValue {
		t.Fatalf("expected the non-colliding replacement to be stored, got %q", got)
	}
}

// Deleting every secret leaves the client unable to authenticate. The operator owns its secrets,
// so it mints a replacement rather than leaving it broken.
func TestReconcileSecret_MintsWhenAllSecretsDeleted(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	creates := 0
	apiClient := clientSecretClient(t, "minted-secret", &creates)

	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 1 {
		t.Fatalf("expected a replacement to be minted for a client with no secrets, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != "minted-secret" {
		t.Fatalf("expected the replacement to be stored, got %q", got)
	}
}

// The one case the operator must not replace, however the Pocket-ID side looks.
func TestReconcileSecret_StoreClientSecretDisabledNeverMintsOverDeletedSecret(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	oidcClient.Spec.Secret = &pocketidinternalv1alpha1.OIDCClientSecretSpec{StoreClientSecret: new(false)}
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	creates := 0
	apiClient := clientSecretClient(t, "must-not-be-minted", &creates)

	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, nil, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}
	if creates != 0 {
		t.Fatalf("expected an externally-managed secret to be left alone, got %d creates", creates)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != storedSecretValue {
		t.Fatalf("expected the existing value to be carried forward, got %q", got)
	}
}

// Retirement follows the durable write, so by the time ReconcileSecret returns the previous secret
// is gone and the new one is in the Secret.
func TestReconcileSecret_RotationRetiresThePreviousSecret(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	oidcClient.Annotations = map[string]string{regenerateClientSecretAnnotation: "true"}
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	// The secret whose value is in the credentials Secret, so the rotation has something to
	// supersede.
	previous := secretWithPrefix("previous", pocketid.SecretPrefix(storedSecretValue), 24*time.Hour)
	var deleted []string
	held := []pid.ClientSecretDto{previous}
	apiClient := pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPost:
			held = append(held, secretWithPrefix("created-rotated-secret", pocketid.SecretPrefix("rotated-secret"), 0))
			writeCreatedClientSecret(w, "rotated-secret")
		case http.MethodDelete:
			id := path.Base(req.URL.Path)
			deleted = append(deleted, id)
			held = slices.DeleteFunc(held, func(s pid.ClientSecretDto) bool { return s.ID == id })
			w.WriteHeader(http.StatusNoContent)
		default:
			entries := make([]string, 0, len(held))
			for _, secret := range held {
				entries = append(entries, fmt.Sprintf(`{"id":%q,"prefix":%q,"isActive":true}`, secret.ID, secret.Prefix))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, "[%s]", strings.Join(entries, ","))
		}
	}))

	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, []pid.ClientSecretDto{previous}, ""); err != nil {
		t.Fatalf("ReconcileSecret: %v", err)
	}

	stored := &corev1.Secret{}
	if err := r.Get(ctx, client.ObjectKey{Name: "my-client-oidc-credentials", Namespace: testNamespace}, stored); err != nil {
		t.Fatalf("get credentials secret: %v", err)
	}
	if got := string(stored.Data["client_secret"]); got != "rotated-secret" {
		t.Fatalf("expected the rotated value to be stored, got %q", got)
	}
	if len(deleted) != 1 || deleted[0] != "previous" {
		t.Fatalf("expected the previous secret to be retired, got %v", deleted)
	}
}

// A manual rotation is done once its Secret is written. A failure after that, here retiring the
// previous secret, must not leave the request pending, or the retry mints again and retires the
// secret apps may already have loaded.
func TestReconcileSecret_ManualRotationClearsRequestBeforeRetirement(t *testing.T) {
	ctx := context.Background()
	oidcClient := retentionClient(nil)
	oidcClient.Annotations = map[string]string{regenerateClientSecretAnnotation: "true"}
	instance := retentionInstance()
	r := retentionReconciler(t, oidcClient, instance, credentialsSecret())

	previous := secretWithPrefix("previous", pocketid.SecretPrefix(storedSecretValue), 24*time.Hour)
	creates := 0
	apiClient := pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPost:
			creates++
			writeCreatedClientSecret(w, "rotated-secret")
		case http.MethodDelete:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `[{"id":%q,"prefix":%q,"isActive":true}]`, previous.ID, previous.Prefix)
		}
	}))

	if err := r.ReconcileSecret(ctx, oidcClient, instance, apiClient, []pid.ClientSecretDto{previous}, ""); err == nil {
		t.Fatal("expected the failed retirement to surface")
	}

	live := &pocketidinternalv1alpha1.PocketIDOIDCClient{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(oidcClient), live); err != nil {
		t.Fatalf("get OIDC client: %v", err)
	}
	if helpers.HasAnnotation(live, regenerateClientSecretAnnotation, "true") {
		t.Fatal("expected the regenerate annotation to be removed once the rotated secret was stored")
	}

	rotated := secretWithPrefix("rotated", pocketid.SecretPrefix("rotated-secret"), 0)
	_ = r.ReconcileSecret(ctx, live, instance, apiClient, []pid.ClientSecretDto{previous, rotated}, "")
	if creates != 1 {
		t.Fatalf("expected exactly one mint across the failed pass and its retry, got %d", creates)
	}
}
