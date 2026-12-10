package claimmappingpolicy

import (
	"context"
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

// policyServer serves the given policies with Pocket-ID's substring search, and answers a
// create with ID "created". It returns how many creates it answered.
func policyServer(t *testing.T, policies ...pid.ClaimMappingPolicyMetadataDto) (*pocketid.Client, *int) {
	t.Helper()
	creates := new(int)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/admin/claim-mapping-policies", func(w http.ResponseWriter, r *http.Request) {
		var data []pid.ClaimMappingPolicyMetadataDto
		for _, policy := range policies {
			if strings.Contains(policy.Name, r.URL.Query().Get("search")) {
				data = append(data, policy)
			}
		}
		pocketidtest.WriteJSON(w, http.StatusOK, pid.PaginatedClaimmappingpolicyClaimMappingPolicyMetadataDto{Data: data})
	})
	mux.HandleFunc("POST /api/admin/claim-mapping-policies", func(w http.ResponseWriter, _ *http.Request) {
		*creates++
		pocketidtest.WriteJSON(w, http.StatusCreated, pid.ClaimMappingPolicyDto{ID: "created"})
	})
	return pocketidtest.NewClient(t, mux), creates
}

func TestCreateOrAdoptPolicy(t *testing.T) {
	scheme := runtime.NewScheme()
	_ = pocketidinternalv1alpha1.AddToScheme(scheme)
	builtIn := pid.ClaimMappingPolicyMetadataDto{ID: pocketid.BuiltInClaimMappingPolicyID, Name: pocketid.BuiltInClaimMappingPolicyName}

	for _, tc := range []struct {
		name        string
		policyName  string
		existing    []pid.ClaimMappingPolicyMetadataDto
		wantID      string
		wantCreates int
		wantErr     bool
	}{
		{
			name:       "adopts the exact name among substring matches",
			policyName: "orders",
			existing:   []pid.ClaimMappingPolicyMetadataDto{{ID: "orders-v2", Name: "orders-v2"}, {ID: "orders", Name: "orders"}},
			wantID:     "orders",
		},
		{
			name:        "creates when only a longer name matches",
			policyName:  "orders",
			existing:    []pid.ClaimMappingPolicyMetadataDto{{ID: "orders-v2", Name: "orders-v2"}},
			wantID:      "created",
			wantCreates: 1,
		},
		{
			name:        "never adopts the read-only built-in policy",
			policyName:  pocketid.BuiltInClaimMappingPolicyName,
			existing:    []pid.ClaimMappingPolicyMetadataDto{builtIn},
			wantID:      "created",
			wantCreates: 1,
		},
		{
			name:       "fails rather than guessing between policies sharing the name",
			policyName: "dup",
			existing:   []pid.ClaimMappingPolicyMetadataDto{{ID: "dup-1", Name: "dup"}, {ID: "dup-2", Name: "dup"}},
			wantErr:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "policy", Namespace: "default"},
				Spec:       pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{Name: tc.policyName},
			}
			c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(policy).WithStatusSubresource(policy).Build()
			apiClient, creates := policyServer(t, tc.existing...)

			err := (&Reconciler{BaseReconciler: common.BaseReconciler{Client: c}}).createOrAdoptPolicy(context.Background(), policy, apiClient, pid.ClaimMappingPolicyInputDto{Name: tc.policyName})
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("createOrAdoptPolicy: %v", err)
			}

			updated := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}
			if err := c.Get(context.Background(), client.ObjectKeyFromObject(policy), updated); err != nil {
				t.Fatal(err)
			}
			if updated.Status.PolicyID != tc.wantID || *creates != tc.wantCreates {
				t.Errorf("got policyID %q after %d creates, want %q after %d", updated.Status.PolicyID, *creates, tc.wantID, tc.wantCreates)
			}
		})
	}
}
