package instance

import (
	"context"
	"testing"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// A disabled kind must fail only the specs that need it. The nil Client panics on any request.
func TestDisabledFeatures(t *testing.T) {
	r := &Reconciler{Disabled: common.DisabledFeatures{PersistentVolumeClaims: true, HTTPRoutes: true, PodDisruptionBudgets: true}}
	pvc := pocketidinternalv1alpha1.PVCConfig{Enabled: true}
	claimed := pocketidinternalv1alpha1.PVCConfig{Enabled: true, ExistingClaim: "mine"}

	for name, tc := range map[string]struct {
		reconcile func(context.Context, *pocketidinternalv1alpha1.PocketIDInstance) error
		spec      pocketidinternalv1alpha1.PocketIDInstanceSpec
		wantErr   bool
	}{
		"no persistence":  {r.reconcileVolume, pocketidinternalv1alpha1.PocketIDInstanceSpec{}, false},
		"existing claim":  {r.reconcileVolume, pocketidinternalv1alpha1.PocketIDInstanceSpec{Persistence: pocketidinternalv1alpha1.PersistenceConfig{PVCConfig: claimed}}, false},
		"StatefulSet PVC": {r.reconcileVolume, pocketidinternalv1alpha1.PocketIDInstanceSpec{DeploymentType: "StatefulSet", Persistence: pocketidinternalv1alpha1.PersistenceConfig{PVCConfig: pvc}}, false},
		"managed PVC":     {r.reconcileVolume, pocketidinternalv1alpha1.PocketIDInstanceSpec{Persistence: pocketidinternalv1alpha1.PersistenceConfig{PVCConfig: pvc}}, true},
		"no route":        {r.reconcileHTTPRoute, pocketidinternalv1alpha1.PocketIDInstanceSpec{}, false},
		"route":           {r.reconcileHTTPRoute, pocketidinternalv1alpha1.PocketIDInstanceSpec{Route: &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}}, true},
		"no PDB":          {r.reconcilePodDisruptionBudget, pocketidinternalv1alpha1.PocketIDInstanceSpec{}, false},
		"PDB": {r.reconcilePodDisruptionBudget, pocketidinternalv1alpha1.PocketIDInstanceSpec{
			Replicas: new(int32(2)), PodDisruptionBudget: &pocketidinternalv1alpha1.PodDisruptionBudgetConfig{Enabled: true},
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			if err := tc.reconcile(t.Context(), &pocketidinternalv1alpha1.PocketIDInstance{Spec: tc.spec}); (err != nil) != tc.wantErr {
				t.Errorf("error = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}
