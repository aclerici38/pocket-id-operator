package user

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

const (
	createdAt  = "2026-01-01T00:00:00Z"
	lastUsedAt = "2026-11-01T00:00:00Z"
	expiresAt  = "2030-01-01T00:00:00Z"
	renewedAt  = "2031-01-01T00:00:00Z"
	keysPath   = "/api/api-keys"
	key1Path   = "/api/api-keys/key-1"
	renew1Path = "/api/api-keys/key-1/renew"
)

func at(value string) time.Time {
	t, _ := time.Parse(time.RFC3339, value)
	return t
}

// fakeKeys serves the user's API keys from keys, recording each write and failing them with writeStatus if set.
type fakeKeys struct {
	keys        map[string]pid.APIKeyDto
	writes      []string
	writeStatus int
}

func newFakeKeys(t *testing.T, writeStatus int, keys ...pid.APIKeyDto) (*pocketid.Client, *fakeKeys) {
	t.Helper()
	f := &fakeKeys{keys: map[string]pid.APIKeyDto{}, writeStatus: writeStatus}
	for _, key := range keys {
		f.keys[key.ID] = key
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+keysPath, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data":       slices.Collect(maps.Values(f.keys)),
			"pagination": map[string]int{"currentPage": 1, "totalPages": 1},
		})
	})
	mux.HandleFunc("POST "+keysPath, f.write(http.StatusCreated, func(key pid.APIKeyDto, _ string) any {
		key.ID, key.CreatedAt = "key-new", at(createdAt)
		f.keys[key.ID] = key
		return pid.APIKeyResponseDto{APIKey: key, Token: "new-token"}
	}))
	mux.HandleFunc("PATCH /api/api-keys/{id}", f.write(http.StatusOK, func(body pid.APIKeyDto, id string) any {
		key := f.keys[id]
		key.Name, key.Description, key.Scopes = body.Name, body.Description, body.Scopes
		f.keys[id] = key
		return key
	}))
	mux.HandleFunc("POST /api/api-keys/{id}/renew", f.write(http.StatusOK, func(body pid.APIKeyDto, id string) any {
		key := f.keys[id]
		key.ExpiresAt = body.ExpiresAt
		f.keys[id] = key
		return pid.APIKeyResponseDto{APIKey: key, Token: "renewed-token"}
	}))
	mux.HandleFunc("DELETE /api/api-keys/{id}", f.write(http.StatusNoContent, func(_ pid.APIKeyDto, id string) any {
		delete(f.keys, id)
		return nil
	}))
	// Pocket-ID rejects every stored token; only a process checking converged keys asks.
	mux.HandleFunc("GET /api/features", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	return pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !serveSession(w, r) {
			mux.ServeHTTP(w, r)
		}
	})), f
}

func (f *fakeKeys) write(status int, apply func(body pid.APIKeyDto, id string) any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
		if f.writeStatus != 0 {
			w.WriteHeader(f.writeStatus)
			return
		}
		var body pid.APIKeyDto
		_ = json.NewDecoder(r.Body).Decode(&body)
		resp := apply(body, r.PathValue("id"))
		w.WriteHeader(status)
		if resp != nil {
			_ = json.NewEncoder(w).Encode(resp)
		}
	}
}

// serveSession answers the session flow around API key requests.
func serveSession(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/api/admin/users/user-1/one-time-access-token":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"one-time-token"}`))
	case "/api/one-time-access-token":
		http.SetCookie(w, &http.Cookie{Name: "session_token", Value: "session-value"})
	case "/api/webauthn/logout":
		w.WriteHeader(http.StatusNoContent)
	default:
		return false
	}
	return true
}

func newAPIKeyReconciler(user *pocketidinternalv1alpha1.PocketIDUser, objs ...client.Object) (*Reconciler, client.Client) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)

	fc := fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(objs, user)...).WithStatusSubresource(user).Build()
	r := &Reconciler{BaseReconciler: common.BaseReconciler{Client: fc, APIReader: fc}}
	return r, fc
}

func storedKeySecret(user *pocketidinternalv1alpha1.PocketIDUser) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "user-key-key", Namespace: user.Namespace, Annotations: map[string]string{apiKeyIDAnnotation: "key-1"}, OwnerReferences: []metav1.OwnerReference{{UID: user.UID, Controller: new(true)}}}, Data: map[string][]byte{APIKeySecretKey: []byte("original")}}
}

func TestReconcileAPIKeys(t *testing.T) {
	spec := pocketidinternalv1alpha1.APIKeySpec{Name: "key", ExpiresAt: expiresAt, Description: "desc", Scopes: []string{"account:read"}}
	stored := pid.APIKeyDto{ID: "key-1", Name: "key", Description: "desc", CreatedAt: at(createdAt), ExpiresAt: at(expiresAt), LastUsedAt: new(at(lastUsedAt)), Scopes: []string{"account:read"}}
	tracked := pocketidinternalv1alpha1.APIKeyStatus{Name: "key", ID: "key-1", CreatedAt: createdAt, ExpiresAt: expiresAt, SecretName: "user-key-key"}
	withStatus := func(s pocketidinternalv1alpha1.APIKeyStatus, edit func(*pocketidinternalv1alpha1.APIKeyStatus)) []pocketidinternalv1alpha1.APIKeyStatus {
		edit(&s)
		return []pocketidinternalv1alpha1.APIKeyStatus{s}
	}

	tests := []struct {
		name        string
		spec        func(*pocketidinternalv1alpha1.APIKeySpec)
		status      []pocketidinternalv1alpha1.APIKeyStatus
		stored      []pid.APIKeyDto
		writeStatus int
		emptyToken  bool
		converged   bool
		wantWrites  []string
		wantStatus  []pocketidinternalv1alpha1.APIKeyStatus
		wantToken   string
		wantErr     bool
	}{
		{
			name:       "creates a key Pocket-ID doesn't have",
			wantWrites: []string{"POST " + keysPath, "PATCH /api/api-keys/key-new"},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.ID = "key-new" }),
			wantToken:  "new-token",
		},
		{
			name:        "records no issued ID when Pocket-ID rejects the key",
			wantStatus:  []pocketidinternalv1alpha1.APIKeyStatus{{Name: "key", SecretName: "user-key-key"}},
			writeStatus: http.StatusBadRequest,
			wantWrites:  []string{"POST " + keysPath},
			wantErr:     true,
		},
		{
			name:       "recreates a key deleted outside the operator",
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			wantWrites: []string{"POST " + keysPath, "PATCH /api/api-keys/key-new"},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.ID = "key-new" }),
			wantToken:  "new-token",
		},
		{
			name:       "adopts the key its token Secret names when status lost the ID",
			stored:     []pid.APIKeyDto{stored},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
		},
		{
			name:       "leaves a key in sync alone and records its last use",
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
		},
		{
			name:       "ignores scope order",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.Scopes = []string{"users:read", "account:read"} },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{{ID: "key-1", Name: "key", Description: "desc", CreatedAt: at(createdAt), ExpiresAt: at(expiresAt), Scopes: []string{"account:read", "users:read"}}},
			wantStatus: []pocketidinternalv1alpha1.APIKeyStatus{tracked},
		},
		{
			name:       "updates drifted scopes in place",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.Scopes = []string{"account:read", "users:read"} },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			wantWrites: []string{"PATCH " + key1Path},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
		},
		{
			name:       "updates a drifted description in place",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.Description = "changed" },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			wantWrites: []string{"PATCH " + key1Path},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
		},
		{
			name:        "reports an update Pocket-ID refuses",
			spec:        func(s *pocketidinternalv1alpha1.APIKeySpec) { s.Scopes = []string{"users:read"} },
			status:      []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:      []pid.APIKeyDto{stored},
			writeStatus: http.StatusBadRequest,
			wantWrites:  []string{"PATCH " + key1Path},
			wantStatus:  []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			wantErr:     true,
		},
		{
			name:       "renews a key whose explicit expiry changed",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.ExpiresAt = renewedAt },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			wantWrites: []string{"POST " + renew1Path},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) {
				s.ExpiresAt, s.LastUsedAt = renewedAt, lastUsedAt
			}),
			wantToken: "renewed-token",
		},
		{
			name:       "renews an empty token with the existing expiry when none is set",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.ExpiresAt = "" },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			emptyToken: true,
			wantWrites: []string{"POST " + renew1Path},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
			wantToken:  "renewed-token",
		},
		{
			name:       "renews a rejected token with the existing expiry when none is set",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.ExpiresAt = "" },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			converged:  true,
			wantWrites: []string{"POST " + renew1Path},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
			wantToken:  "renewed-token",
		},
		{
			name:       "keeps the expiry Pocket-ID chose when none is set",
			spec:       func(s *pocketidinternalv1alpha1.APIKeySpec) { s.ExpiresAt = "" },
			status:     []pocketidinternalv1alpha1.APIKeyStatus{tracked},
			stored:     []pid.APIKeyDto{stored},
			wantStatus: withStatus(tracked, func(s *pocketidinternalv1alpha1.APIKeyStatus) { s.LastUsedAt = lastUsedAt }),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			keySpec := spec
			keySpec.Scopes = slices.Clone(spec.Scopes)
			if tt.spec != nil {
				tt.spec(&keySpec)
			}
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default"},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{keySpec}},
				Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1", APIKeys: tt.status},
			}
			if tt.converged {
				user.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue}}
			}
			tokenSecret := storedKeySecret(user)
			if tt.emptyToken {
				tokenSecret.Data[APIKeySecretKey] = []byte{}
			}
			r, fc := newAPIKeyReconciler(user, tokenSecret)
			apiClient, keys := newFakeKeys(t, tt.writeStatus, tt.stored...)

			err := r.reconcileAPIKeys(ctx, user, apiClient, "default", "instance")
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(keys.writes, tt.wantWrites) {
				t.Errorf("writes = %v, want %v", keys.writes, tt.wantWrites)
			}
			if _, checked := r.apiKeysChecked.Load(user.UID); checked == tt.wantErr {
				t.Errorf("keys checked = %v, want %v", checked, !tt.wantErr)
			}
			if !reflect.DeepEqual(user.Status.APIKeys, tt.wantStatus) {
				t.Errorf("status.apiKeys = %+v, want %+v", user.Status.APIKeys, tt.wantStatus)
			}

			secret := &corev1.Secret{}
			err = fc.Get(ctx, types.NamespacedName{Name: "user-key-key", Namespace: "default"}, secret)
			if tt.wantToken == "" {
				if err != nil || string(secret.Data[APIKeySecretKey]) != "original" {
					t.Errorf("expected existing token to be preserved, got err=%v", err)
				}
				return
			}
			if got := string(secret.Data[APIKeySecretKey]); err != nil || got != tt.wantToken {
				t.Errorf("token secret = %q (err=%v), want %q", got, err, tt.wantToken)
			}
		})
	}
}

// A token Pocket-ID issued but the Secret never received must be replaced by the retry.
func TestReconcileAPIKeys_RetriesTokenThatWasNotSaved(t *testing.T) {
	tests := []struct {
		name       string
		stored     []pid.APIKeyDto
		wantWrites []string
		wantToken  string
	}{
		{
			name:       "recovers a created key whose token was lost",
			wantWrites: []string{"POST " + keysPath, "DELETE /api/api-keys/key-new", "POST " + keysPath, "PATCH /api/api-keys/key-new"},
			wantToken:  "new-token",
		},
		{
			name:       "renews again although Pocket-ID already has the expiry",
			stored:     []pid.APIKeyDto{{ID: "key-1", Name: "key", ExpiresAt: at(expiresAt)}},
			wantWrites: []string{"POST " + renew1Path, "POST " + renew1Path},
			wantToken:  "renewed-token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default"},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{{Name: "key", ExpiresAt: renewedAt}}},
				Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1", APIKeys: []pocketidinternalv1alpha1.APIKeyStatus{{Name: "key", ID: "key-1", ExpiresAt: expiresAt}}},
			}
			r, fc := newAPIKeyReconciler(user)
			r.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
				Apply: func(context.Context, client.WithWatch, runtime.ApplyConfiguration, ...client.ApplyOption) error {
					return stderrors.New("apply refused")
				},
			})
			apiClient, keys := newFakeKeys(t, 0, tt.stored...)

			if err := r.reconcileAPIKeys(t.Context(), user, apiClient, "default", "instance"); err == nil {
				t.Fatal("expected an error")
			}
			r.Client = fc
			if err := r.reconcileAPIKeys(t.Context(), user, apiClient, "default", "instance"); err != nil {
				t.Fatalf("retry: %v", err)
			}

			if !slices.Equal(keys.writes, tt.wantWrites) {
				t.Errorf("writes = %v, want %v", keys.writes, tt.wantWrites)
			}
			if len(keys.keys) != 1 {
				t.Errorf("keys in Pocket-ID = %v, want one", keys.keys)
			}
			secret := &corev1.Secret{}
			err := fc.Get(t.Context(), types.NamespacedName{Name: "user-key-key", Namespace: "default"}, secret)
			if got := string(secret.Data[APIKeySecretKey]); err != nil || got != tt.wantToken {
				t.Errorf("token secret = %q (err=%v), want %q", got, err, tt.wantToken)
			}
		})
	}
}

// Pocket-ID only renews to a future expiry, so restoring an expired key's token takes the default.
func TestReconcileAPIKeys_RestoresExpiredKeyWithDefaultExpiry(t *testing.T) {
	user := &pocketidinternalv1alpha1.PocketIDUser{
		ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default"},
		Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{{Name: "key"}}},
		Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1", APIKeys: []pocketidinternalv1alpha1.APIKeyStatus{{Name: "key", ID: "key-1", ExpiresAt: createdAt}}},
	}
	r, _ := newAPIKeyReconciler(user)
	apiClient, keys := newFakeKeys(t, 0, pid.APIKeyDto{ID: "key-1", Name: "key", ExpiresAt: at(createdAt)})

	if err := r.reconcileAPIKeys(t.Context(), user, apiClient, "default", "instance"); err != nil {
		t.Fatal(err)
	}
	if got := keys.keys["key-1"].ExpiresAt; !got.After(time.Now()) {
		t.Errorf("renewed expiry = %v, want the future default", got)
	}
}

func TestReconcileAPIKeys_RecoversSavedTokenAfterStatusFailure(t *testing.T) {
	for _, tc := range []struct {
		name       string
		renew      bool
		wantWrites []string
		wantToken  string
	}{
		{name: "keeps the saved token", wantWrites: []string{"POST " + keysPath, "PATCH /api/api-keys/key-new"}, wantToken: "new-token"},
		{
			name:       "retries a renewal whose token wasn't saved",
			renew:      true,
			wantWrites: []string{"POST " + keysPath, "POST /api/api-keys/key-new/renew", "POST /api/api-keys/key-new/renew", "PATCH /api/api-keys/key-new"},
			wantToken:  "renewed-token",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			user := &pocketidinternalv1alpha1.PocketIDUser{ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default", UID: "user-uid"}, Spec: pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{{Name: "key", ExpiresAt: expiresAt}}}, Status: pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1"}}
			r, fc := newAPIKeyReconciler(user)
			r.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
				SubResourcePatch: func(ctx context.Context, c client.Client, sub string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
					if apiKeyStatus(obj.(*pocketidinternalv1alpha1.PocketIDUser), "key").ID != "" {
						return stderrors.New("status write failed")
					}
					return c.SubResource(sub).Patch(ctx, obj, patch, opts...)
				},
			})
			apiClient, keys := newFakeKeys(t, 0)
			if err := r.reconcileAPIKeys(ctx, user, apiClient, "default", "instance"); err == nil {
				t.Fatal("expected status failure")
			}
			if err := fc.Get(ctx, client.ObjectKeyFromObject(user), user); err != nil {
				t.Fatal(err)
			}
			if id := apiKeyStatus(user, "key").ID; id != "" {
				t.Fatalf("unexpected saved ID %s", id)
			}
			if tc.renew {
				user.Spec.APIKeys[0].ExpiresAt = renewedAt
				r.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
					Apply: func(context.Context, client.WithWatch, runtime.ApplyConfiguration, ...client.ApplyOption) error {
						return stderrors.New("secret write failed")
					},
				})
				if err := r.reconcileAPIKeys(ctx, user, apiClient, "default", "instance"); err == nil {
					t.Fatal("expected secret failure")
				}
			}
			r.Client = fc
			if err := r.reconcileAPIKeys(ctx, user, apiClient, "default", "instance"); err != nil {
				t.Fatal(err)
			}
			secret := &corev1.Secret{}
			if err := fc.Get(ctx, client.ObjectKey{Namespace: "default", Name: "user-key-key"}, secret); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(keys.writes, tc.wantWrites) || apiKeyStatus(user, "key").ID != "key-new" || string(secret.Data[APIKeySecretKey]) != tc.wantToken {
				t.Fatalf("retry did not recover the saved issuance: writes %v, status %v, token %q", keys.writes, user.Status.APIKeys, secret.Data[APIKeySecretKey])
			}
		})
	}
}

func TestReconcileAPIKeys_SkipsSessionOnceConverged(t *testing.T) {
	spec := []pocketidinternalv1alpha1.APIKeySpec{{Name: "key", Scopes: []string{"account:read"}}}
	tracked := []pocketidinternalv1alpha1.APIKeyStatus{{Name: "key", ID: "key-1", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}}
	expired := []pocketidinternalv1alpha1.APIKeyStatus{{Name: "key", ID: "key-1", ExpiresAt: createdAt}}
	ready := func(status metav1.ConditionStatus, generation int64) []metav1.Condition {
		return []metav1.Condition{{Type: "Ready", Status: status, ObservedGeneration: generation}}
	}

	tests := []struct {
		name        string
		spec        []pocketidinternalv1alpha1.APIKeySpec
		status      []pocketidinternalv1alpha1.APIKeyStatus
		conditions  []metav1.Condition
		cacheMiss   bool
		unchecked   bool
		disabled    bool
		probe       int // how Pocket-ID answers a token check, which only an unchecked process makes
		wantSession bool
	}{
		{name: "without keys", conditions: ready(metav1.ConditionFalse, 1), unchecked: true},
		{name: "when the current spec was reconciled", spec: spec, status: tracked, conditions: ready(metav1.ConditionTrue, 2)},
		{name: "when only the live reader sees the token", spec: spec, status: tracked, conditions: ready(metav1.ConditionTrue, 2), cacheMiss: true},
		{name: "when a new process finds the tokens valid", spec: spec, status: tracked, conditions: ready(metav1.ConditionTrue, 2), unchecked: true, probe: http.StatusOK},
		{name: "when a new process finds only expired tokens", spec: spec, status: expired, conditions: ready(metav1.ConditionTrue, 2), unchecked: true},
		{name: "not when a new process finds a token rejected", spec: spec, status: tracked, conditions: ready(metav1.ConditionTrue, 2), unchecked: true, probe: http.StatusUnauthorized, wantSession: true},
		{name: "not when the spec changed since", spec: spec, status: tracked, conditions: ready(metav1.ConditionTrue, 1), wantSession: true},
		{name: "not when the last reconcile failed", spec: spec, status: tracked, conditions: ready(metav1.ConditionFalse, 2), wantSession: true},
		{name: "not when a key was never created", spec: spec, conditions: ready(metav1.ConditionTrue, 2), wantSession: true},
		{name: "not when every key was removed from the spec", status: tracked, conditions: ready(metav1.ConditionTrue, 2), wantSession: true},
		{name: "while the user is disabled", spec: spec, conditions: ready(metav1.ConditionFalse, 1), unchecked: true, disabled: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default", Generation: 2},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: tt.spec, Disabled: tt.disabled},
				Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1", APIKeys: tt.status, Conditions: tt.conditions},
			}
			r, _ := newAPIKeyReconciler(user, storedKeySecret(user))
			if tt.cacheMiss {
				r.Client = fake.NewClientBuilder().WithScheme(r.Scheme()).WithObjects(user).Build()
			}
			if !tt.unchecked {
				r.apiKeysChecked.Store(user.UID, struct{}{})
			}
			var gotSession bool
			apiClient := pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/features" {
					if tt.probe == 0 {
						t.Error("unexpected token check")
					}
					w.WriteHeader(max(tt.probe, http.StatusOK))
					return
				}
				gotSession = true
				w.WriteHeader(http.StatusTooManyRequests)
			}))

			err := r.reconcileAPIKeys(t.Context(), user, apiClient, "default", "instance")
			if !tt.wantSession && err != nil {
				t.Fatal(err)
			}
			if gotSession != tt.wantSession {
				t.Errorf("session started = %v, want %v", gotSession, tt.wantSession)
			}
		})
	}
}

func TestReconcileAPIKeys_InvalidSecretName(t *testing.T) {
	tests := []struct{ name, user, key string }{
		{name: "invalid key name", user: "user", key: "CI Key"},
		{name: "too long with the user name", user: strings.Repeat("u", 246), key: "key"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: tt.user, Namespace: "default"},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{{Name: tt.key, Scopes: []string{"account:read"}}}},
				Status:     pocketidinternalv1alpha1.PocketIDUserStatus{UserID: "user-1"},
			}
			r, _ := newAPIKeyReconciler(user)
			apiClient := pocketidtest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected request to Pocket-ID: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusInternalServerError)
			}))

			err := r.reconcileAPIKeys(t.Context(), user, apiClient, "default", "instance")
			if err == nil || !strings.Contains(err.Error(), "invalid Secret name") {
				t.Errorf("err = %v, want an invalid Secret name", err)
			}
		})
	}
}

func TestReconcileAPIKeys_RemovedKey(t *testing.T) {
	tests := []struct {
		name        string
		status      pocketidinternalv1alpha1.APIKeyStatus
		labels      map[string]string
		writeStatus int
		deleteFails bool
		wantWrites  []string
		wantKept    bool
		wantErr     bool
	}{
		{
			name:       "forgets the key once revoked",
			status:     pocketidinternalv1alpha1.APIKeyStatus{Name: "removed", ID: "key-1", SecretName: "removed-key"},
			labels:     map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
			wantWrites: []string{"DELETE " + key1Path},
		},
		{
			name:        "keeps the key for a retry when revoking fails",
			status:      pocketidinternalv1alpha1.APIKeyStatus{Name: "removed", ID: "key-1", SecretName: "removed-key"},
			labels:      map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
			writeStatus: http.StatusBadRequest,
			wantWrites:  []string{"DELETE " + key1Path},
			wantKept:    true,
			wantErr:     true,
		},
		{
			name:        "keeps the key for a retry when deleting its secret fails",
			status:      pocketidinternalv1alpha1.APIKeyStatus{Name: "removed", ID: "key-1", SecretName: "removed-key"},
			labels:      map[string]string{common.ManagedByLabelKey: common.ManagedByLabelValue},
			deleteFails: true,
			wantWrites:  []string{"DELETE " + key1Path},
			wantKept:    true,
			wantErr:     true,
		},
		// A key recorded without an ID, as v2 secretRef keys were, was never created by the operator and has nothing to revoke.
		{
			name:   "forgets a key without an ID and keeps its unmanaged secret",
			status: pocketidinternalv1alpha1.APIKeyStatus{Name: "legacy", SecretName: "removed-key"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "user", Namespace: "default"},
				Status: pocketidinternalv1alpha1.PocketIDUserStatus{
					UserID:  "user-1",
					APIKeys: []pocketidinternalv1alpha1.APIKeyStatus{tt.status},
				},
			}
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "removed-key", Namespace: "default", OwnerReferences: []metav1.OwnerReference{{UID: user.UID, Controller: new(true)}}, Labels: tt.labels}}
			r, fc := newAPIKeyReconciler(user, secret)
			if tt.deleteFails {
				r.Client = interceptor.NewClient(fc.(client.WithWatch), interceptor.Funcs{
					Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
						return stderrors.New("delete failed")
					},
				})
			}
			apiClient, keys := newFakeKeys(t, tt.writeStatus, pid.APIKeyDto{ID: "key-1", Name: "removed"})

			err := r.reconcileAPIKeys(ctx, user, apiClient, "default", "instance")
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(keys.writes, tt.wantWrites) {
				t.Errorf("writes = %v, want %v", keys.writes, tt.wantWrites)
			}
			if got := len(user.Status.APIKeys) == 1; got != tt.wantKept {
				t.Errorf("status.apiKeys = %v, want kept=%v", user.Status.APIKeys, tt.wantKept)
			}
			err = fc.Get(ctx, types.NamespacedName{Name: "removed-key", Namespace: "default"}, &corev1.Secret{})
			wantSecret := tt.wantKept || tt.labels == nil
			if wantSecret != (err == nil) || (!wantSecret && !errors.IsNotFound(err)) {
				t.Errorf("secret kept = %v (err=%v), want %v", err == nil, err, wantSecret)
			}
		})
	}
}
