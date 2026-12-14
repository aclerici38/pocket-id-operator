package instance

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

func TestAssetRetries(t *testing.T) {
	writes := map[string]*atomic.Int32{http.MethodPut: {}, http.MethodDelete: {}}
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"currentVersion":"3.1.0"}`))
			return
		}
		if writes[req.Method].Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Start()

	inst := newExternalInstance(srv.URL)
	inst.Spec.UI = &v1alpha1.UIConfig{Assets: &v1alpha1.UIAssets{
		LogoLight: &v1alpha1.UIImage{URL: "https://example.org/light.svg"},
		LogoDark:  &v1alpha1.UIImage{URL: "https://example.org/dark.svg"},
	}}
	r := newReconcilerFor(t, inst, apiKeySecret())
	key := client.ObjectKeyFromObject(inst)
	checkRetry := func(method string, wantApplied int) {
		t.Helper()
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err == nil {
			t.Fatal("expected a failed asset write to fail reconciliation")
		}
		runReconcile(t, r, inst)
		runReconcile(t, r, inst)
		if got := writes[method].Load(); got != 3 {
			t.Fatalf("got %d %s requests, want two initial writes and one retry", got, method)
		}
		if err := r.Get(t.Context(), key, inst); err != nil {
			t.Fatal(err)
		}
		if got := inst.Status.AppliedAssetURLs; len(got) != wantApplied {
			t.Fatalf("applied URLs = %v, want %d", got, wantApplied)
		}
	}

	checkRetry(http.MethodPut, 2)
	inst.Spec.UI = nil
	if err := r.Update(t.Context(), inst); err != nil {
		t.Fatal(err)
	}
	checkRetry(http.MethodDelete, 0)
}
