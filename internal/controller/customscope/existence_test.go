package customscope

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// scopeServer serves the given scopes with Pocket-ID's substring search over key and name.
// A create for a key it already has answers already_in_use, like Pocket-ID's unique key.
func scopeServer(t *testing.T, scopes ...pid.CustomScopeDto) *pocketid.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/oidc/custom-scopes", func(w http.ResponseWriter, r *http.Request) {
		search := r.URL.Query().Get("search")
		var data []pid.CustomScopeDto
		for _, scope := range scopes {
			if strings.Contains(scope.Key, search) || strings.Contains(scope.Name, search) {
				data = append(data, scope)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
	})
	mux.HandleFunc("POST /api/admin/oidc/custom-scopes", func(w http.ResponseWriter, r *http.Request) {
		var input pid.CustomScopeInputDto
		_ = json.NewDecoder(r.Body).Decode(&input)
		for _, scope := range scopes {
			if scope.Key == input.Key {
				writeJSON(w, http.StatusBadRequest, map[string]string{"code": string(pid.CodeAlreadyInUse)})
				return
			}
		}
		writeJSON(w, http.StatusCreated, pid.CustomScopeDto{ID: "created", Key: input.Key})
	})
	return pocketidtest.NewClient(t, mux)
}

func TestCreateOrAdoptScope(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)

	for _, tc := range []struct {
		name     string
		existing []pid.CustomScopeDto
		wantID   string
	}{
		{"creates a new key", []pid.CustomScopeDto{{ID: "other", Key: "read:orders:all"}}, "created"},
		{"adopts the exact key among substring matches", []pid.CustomScopeDto{{ID: "longer", Key: "read:orders:all"}, {ID: "existing", Key: "read:orders"}}, "existing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := &pocketidinternalv1alpha1.PocketIDCustomScope{
				ObjectMeta: metav1.ObjectMeta{Name: "scope", Namespace: "default"},
				Spec:       pocketidinternalv1alpha1.PocketIDCustomScopeSpec{Key: "read:orders", Description: "Read your orders"},
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(scope).WithStatusSubresource(scope).Build()

			if err := (&Reconciler{BaseReconciler: common.BaseReconciler{Client: c}}).createOrAdoptScope(context.Background(), scope, scopeServer(t, tc.existing...)); err != nil {
				t.Fatalf("createOrAdoptScope: %v", err)
			}

			updated := &pocketidinternalv1alpha1.PocketIDCustomScope{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(scope), updated); err != nil {
				t.Fatal(err)
			}
			if updated.Status.ScopeID != tc.wantID {
				t.Errorf("got scopeID %q, want %q", updated.Status.ScopeID, tc.wantID)
			}
		})
	}
}
