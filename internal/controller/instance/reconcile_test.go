package instance

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

// A failing step must not stop the later ones, and must show on Ready. The API reports
// an unsupported version, so the halting Exit also proves the API steps are skipped.
func TestReconcile_FailedStepRunsTheRestAndSetsNotReady(t *testing.T) {
	ctx := context.Background()
	inst := managedInstance("ghcr.io/pocket-id/pocket-id:v2.19.3")
	inst.Spec.Persistence.Enabled = true
	inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}
	r := newManagedReconciler(t, inst, "2.13.0") // without Gateway API, so the HTTPRoute step fails

	key := types.NamespacedName{Name: inst.Name, Namespace: inst.Namespace}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
		t.Fatal("Reconcile: want the HTTPRoute error, got nil")
	}

	if err := r.Get(ctx, types.NamespacedName{Name: inst.Name + "-data", Namespace: inst.Namespace}, &corev1.PersistentVolumeClaim{}); err != nil {
		t.Errorf("the HTTPRoute failure stopped the PVC being created: %v", err)
	}
	got := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, key, got); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if c := meta.FindStatusCondition(got.Status.Conditions, "Ready"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "HTTPRouteFailed" {
		t.Errorf("Ready = %+v, want False/HTTPRouteFailed", c)
	}
}
