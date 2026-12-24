package instance

import (
	"context"
	"errors"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

// A failing step must not stop the later ones, and the first must show on Ready. A static API key
// Secret the instance doesn't control holds back only the workload. The API reports an unsupported
// version, so the halting Exit also proves the API steps are skipped.
func TestReconcile_FailedStepRunsTheRestAndSetsNotReady(t *testing.T) {
	ctx := context.Background()
	inst := managedInstance("ghcr.io/pocket-id/pocket-id:v3.4.0")
	inst.Spec.Persistence.Enabled = true
	inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}
	r := newManagedReconciler(t, inst, "2.13.0")
	r.GatewayAPI = true
	r.Client = interceptor.NewClient(r.Client.(client.WithWatch), interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*gatewayv1.HTTPRouteList); ok {
				return errors.New("route unavailable")
			}
			return c.List(ctx, list, opts...)
		},
	})

	foreign := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: common.StaticAPIKeySecretName(inst.Name), Namespace: inst.Namespace}}
	if err := r.Create(ctx, foreign); err != nil {
		t.Fatalf("create foreign static API key Secret: %v", err)
	}

	key := types.NamespacedName{Name: inst.Name, Namespace: inst.Namespace}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
		t.Fatal("Reconcile: want the static API key Secret and HTTPRoute errors, got nil")
	}

	if err := r.Get(ctx, types.NamespacedName{Name: inst.Name + "-data", Namespace: inst.Namespace}, &corev1.PersistentVolumeClaim{}); err != nil {
		t.Errorf("a failed step stopped the PVC being created: %v", err)
	}
	if err := r.Get(ctx, key, &appsv1.Deployment{}); err == nil {
		t.Error("the Deployment was applied without the static API key")
	}
	got := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, key, got); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if c := meta.FindStatusCondition(got.Status.Conditions, "Ready"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "StaticAPIKeySecretFailed" {
		t.Errorf("Ready = %+v, want False/StaticAPIKeySecretFailed", c)
	}
}

// With PVCs disabled, enabling persistence must leave the running workload alone.
func TestReconcile_DisabledPVCKeepsWorkload(t *testing.T) {
	ctx := context.Background()
	inst := managedInstance("ghcr.io/pocket-id/pocket-id:v3.4.0")
	inst.Spec.Persistence.Enabled = true
	r := newManagedReconciler(t, inst, "3.3.0")
	r.Disabled.PersistentVolumeClaims = true

	key := client.ObjectKeyFromObject(inst)
	running := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: inst.Name, Namespace: inst.Namespace}}
	if err := r.Create(ctx, running); err != nil {
		t.Fatalf("create Deployment: %v", err)
	}
	if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err == nil {
		t.Fatal("Reconcile: want the disabled PVC error, got nil")
	}

	deployment := &appsv1.Deployment{}
	if err := r.Get(ctx, key, deployment); err != nil {
		t.Fatalf("get Deployment: %v", err)
	}
	if deployment.ResourceVersion != running.ResourceVersion {
		t.Error("the Deployment was updated to use a PVC that will never exist")
	}
	got := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, key, got); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if c := meta.FindStatusCondition(got.Status.Conditions, "Ready"); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "VolumeFailed" {
		t.Errorf("Ready = %+v, want False/VolumeFailed", c)
	}
}

// Without Gateway API at startup, an enabled route restarts the operator once the CRD is
// installed, and otherwise fails the step.
func TestReconcileHTTPRoute_RestartsOnceTheCRDIsInstalled(t *testing.T) {
	for _, installed := range []bool{true, false} {
		mapper := meta.NewDefaultRESTMapper(nil)
		if installed {
			mapper.Add(schema.GroupVersion(gatewayv1.GroupVersion).WithKind("HTTPRoute"), meta.RESTScopeNamespace)
		}
		r := &Reconciler{
			Client: fake.NewClientBuilder().WithRESTMapper(mapper).Build(),
			Exit:   func(int) { panic(errHalted) },
		}
		inst := managedInstance("ghcr.io/pocket-id/pocket-id:v3.4.0")
		inst.Spec.Route = &pocketidinternalv1alpha1.HTTPRouteConfig{Enabled: true}

		halted := func() (halted bool) {
			defer func() { rec, _ := recover().(error); halted = errors.Is(rec, errHalted) }()
			if err := r.reconcileHTTPRoute(context.Background(), inst); err == nil {
				t.Errorf("installed=%t: want an error when not halting, got nil", installed)
			}
			return false
		}()
		if halted != installed {
			t.Errorf("installed=%t: halted = %t", installed, halted)
		}
	}
}
