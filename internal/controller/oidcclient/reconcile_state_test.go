package oidcclient

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// reconcileFixture builds a reconciler whose whole dependency chain — instance, API key,
// referenced API and a fake Pocket-ID holding the client — is satisfied, so Reconcile can run
// end to end. extra adds or overrides routes. It returns the fake client and the API IDs granted to it.
func reconcileFixture(t *testing.T, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, extra map[string]http.HandlerFunc) (*Reconciler, *fakeOIDCClient, *[]string) {
	t.Helper()

	f := newFakeOIDCClient(t, "client-1", "app-before-write")
	var granted []string
	routes := f.routes()
	routes["GET /api/admin/api-access/"+encodedID("client-1")+"/apis"] = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, []any{})
	}
	routes["PUT /api/admin/apis/{id}/clients/"+encodedID("client-1")] = func(w http.ResponseWriter, r *http.Request) {
		granted = append(granted, r.PathValue("id"))
		writeJSON(w, map[string]any{"userDelegatedAccess": true, "userDelegatedPermissionIds": []string{"p-read"}})
	}
	maps.Copy(routes, extra)

	mux := http.NewServeMux()
	for pattern, handler := range routes {
		mux.HandleFunc(pattern, handler)
	}
	// Anything else, the SCIM provider lookup included, is missing.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeStatus(w, http.StatusNotFound, map[string]string{"code": "not_found"})
	})
	ts := httptest.NewTestServer(t, mux)
	ts.Start()

	return reconcilerAgainst(t, ts.URL, oidcClient), f, &granted
}

// reconcilerAgainst builds a reconciler whose instance, API key and referenced API all
// resolve, with the instance pointed at the given Pocket-ID URL.
func reconcilerAgainst(t *testing.T, url string, oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient) *Reconciler {
	t.Helper()

	instance := &pocketidinternalv1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "pid", Namespace: testNamespace},
		Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
			External: &pocketidinternalv1alpha1.ExternalInstanceConfig{
				URL: url,
				APIKeySecretRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: "pid-api-key"},
					Key:                  "api-key",
				},
			},
		},
		Status: pocketidinternalv1alpha1.PocketIDInstanceStatus{
			Version: common.MinimumSupportedPocketIDVersion,
			Conditions: []metav1.Condition{{
				Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready",
				LastTransitionTime: metav1.Now(),
			}},
		},
	}
	apiKeySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pid-api-key", Namespace: testNamespace},
		Data:       map[string][]byte{"api-key": []byte("token")},
	}

	s := runtime.NewScheme()
	if err := pocketidinternalv1alpha1.AddToScheme(s); err != nil {
		t.Fatalf("AddToScheme: %v", err)
	}
	if err := corev1.AddToScheme(s); err != nil {
		t.Fatalf("corev1 AddToScheme: %v", err)
	}

	api := readyAPI([]pocketidinternalv1alpha1.ObservedAPIPermission{{ID: "p-read", Key: "read:orders"}})
	api.Namespace = testNamespace

	c := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(instance, apiKeySecret, api, oidcClient).
		WithStatusSubresource(instance, api, oidcClient).
		WithIndex(&pocketidinternalv1alpha1.PocketIDUserGroup{}, common.UserGroupAllowedOIDCClientIndexKey,
			func(client.Object) []string { return nil }).
		Build()

	return &Reconciler{
		Client:         c,
		APIReader:      c,
		Scheme:         s,
		BaseReconciler: common.BaseReconciler{Client: c, APIReader: c},
	}
}

// adoptedClient is already created in Pocket-ID and already finalized, so Reconcile goes
// straight to the fetch/push/read-back path.
func adoptedClient(generation int64) *pocketidinternalv1alpha1.PocketIDOIDCClient {
	return &pocketidinternalv1alpha1.PocketIDOIDCClient{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "app",
			Namespace:  testNamespace,
			Generation: generation,
			Finalizers: []string{oidcClientFinalizer},
		},
		Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
			Secret: &pocketidinternalv1alpha1.OIDCClientSecretSpec{Enabled: new(false)},
			APIAccess: []pocketidinternalv1alpha1.OIDCClientAPIAccess{{
				APIRef:               pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
				DelegatedPermissions: []string{"read:orders"},
			}},
		},
		Status: pocketidinternalv1alpha1.PocketIDOIDCClientStatus{ClientID: "client-1"},
	}
}

// Ready stamps observedGeneration, so anything gating on it — a GitOps sync check, a
// dependent controller, a human reading kubectl get — reads Ready as "this generation is
// live in Pocket-ID". One reconcile must therefore push the generation's state, take status
// from the write, and only then report Ready.
func TestReconcile_ReadyOnlyAfterStateIsPushedAndObserved(t *testing.T) {
	ctx := context.Background()
	oidcClient := adoptedClient(2)
	r, f, granted := reconcileFixture(t, oidcClient, nil)

	result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oidcClient)})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	if !slices.Equal(*granted, []string{"api-1"}) {
		t.Errorf("expected the generation's API access to be pushed, got %v", *granted)
	}
	if len(f.patches) != 1 {
		t.Errorf("expected one client PATCH, got %v", f.calls)
	}

	var got pocketidinternalv1alpha1.PocketIDOIDCClient
	if err := r.Get(ctx, client.ObjectKeyFromObject(oidcClient), &got); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Status.Name != "app" {
		t.Errorf("status should carry the written state, got %q", got.Status.Name)
	}
	if !readyForGeneration(&got, 2) {
		t.Errorf("expected Ready=True observing generation 2, got %+v", got.Status.Conditions)
	}
	if result.RequeueAfter < common.ResyncInterval {
		t.Errorf("expected the pass to settle on the resync interval, got %v", result.RequeueAfter)
	}
}

// Without a GET first, a 404 on the client's own write is how an out-of-band deletion shows up.
func TestReconcile_ClientDeletedExternallyClearsStatus(t *testing.T) {
	ctx := context.Background()
	oidcClient := adoptedClient(1)
	r, f, _ := reconcileFixture(t, oidcClient, nil)
	f.fail = func(r *http.Request, _ map[string]any) (int, any) {
		return http.StatusNotFound, map[string]string{"code": "not_found"}
	}

	result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oidcClient)})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	var got pocketidinternalv1alpha1.PocketIDOIDCClient
	if err := r.Get(ctx, client.ObjectKeyFromObject(oidcClient), &got); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Status.ClientID != "" {
		t.Errorf("expected status.clientID cleared for recreation, got %q", got.Status.ClientID)
	}
	if result.RequeueAfter != common.RequeueImmediate {
		t.Errorf("RequeueAfter = %v, want %v", result.RequeueAfter, common.RequeueImmediate)
	}
}

func readyForGeneration(oidcClient *pocketidinternalv1alpha1.PocketIDOIDCClient, generation int64) bool {
	for _, cond := range oidcClient.Status.Conditions {
		if cond.Type == "Ready" {
			return cond.Status == metav1.ConditionTrue && cond.ObservedGeneration == generation
		}
	}
	return false
}

// Every pass syncs the SCIM provider itself, since each write the operator makes postpones
// Pocket-ID's debounced sync, and the client is only Ready once the endpoint took the sync.
func TestReconcile_SCIMSyncGatesReady(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		ready  bool
	}{
		"synced":         {http.StatusOK, true},
		"endpoint error": {http.StatusBadGateway, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			oidcClient := adoptedClient(1)
			oidcClient.Spec.SCIM = &pocketidinternalv1alpha1.SCIMSpec{Endpoint: "https://scim.example.com/v2"}
			oidcClient.Status.SCIMProviderID = "scim-1"
			var synced []string
			r, _, _ := reconcileFixture(t, oidcClient, map[string]http.HandlerFunc{
				"PUT /api/admin/scim/service-provider/{id}": func(w http.ResponseWriter, r *http.Request) {
					writeJSON(w, map[string]string{"id": r.PathValue("id")})
				},
				"POST /api/admin/scim/service-provider/{id}/sync": func(w http.ResponseWriter, r *http.Request) {
					synced = append(synced, r.PathValue("id"))
					w.WriteHeader(tc.status)
				},
			})

			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oidcClient)}); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}

			if !slices.Equal(synced, []string{"scim-1"}) {
				t.Errorf("expected one sync of the tracked provider, got %v", synced)
			}
			var got pocketidinternalv1alpha1.PocketIDOIDCClient
			if err := r.Get(ctx, client.ObjectKeyFromObject(oidcClient), &got); err != nil {
				t.Fatalf("get: %v", err)
			}
			if readyForGeneration(&got, 1) != tc.ready {
				t.Errorf("expected Ready=%v, got %+v", tc.ready, got.Status.Conditions)
			}
		})
	}
}
