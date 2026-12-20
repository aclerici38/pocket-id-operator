package instance

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

// versionServer serves a fixed currentVersion, standing in for a running pocket-id.
func versionServer(t *testing.T, version string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"currentVersion":"` + version + `"}`))
	}))
	srv.Start()
	return srv
}

// errHalted stands in for process termination. The injected Exit panics with it rather
// than returning, so tests model os.Exit faithfully: nothing after the halt runs. A fake
// Exit that returned would let the rest of the reconcile proceed and mask an ordering bug.
var errHalted = errors.New("halted")

// runReconcile drives a full Reconcile, reporting whether the operator halted partway
// through instead of completing.
func runReconcile(t *testing.T, r *Reconciler, inst *pocketidinternalv1alpha1.PocketIDInstance) (halted bool) {
	t.Helper()
	defer func() {
		if rec := recover(); rec != nil {
			if err, _ := rec.(error); !errors.Is(err, errHalted) {
				panic(rec)
			}
			halted = true
		}
	}()
	if _, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: inst.Name, Namespace: inst.Namespace},
	}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	return false
}

// newManagedReconciler wires a Reconciler over a fake cluster for a managed (non-external)
// instance, reporting reportedVersion from the API and halting via panic instead of exiting.
func newManagedReconciler(t *testing.T, inst *pocketidinternalv1alpha1.PocketIDInstance, reportedVersion string) *Reconciler {
	t.Helper()
	s := externalTestScheme(t)
	if err := gatewayv1.Install(s); err != nil {
		t.Fatalf("add gateway scheme: %v", err)
	}
	fc := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(inst).
		WithStatusSubresource(inst, &appsv1.Deployment{}).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				// The fake client rejects != field selectors. These tests have no terminal pods.
				options := (&client.ListOptions{}).ApplyOptions(opts)
				if _, ok := list.(*corev1.PodList); ok {
					options.FieldSelector = nil
				}
				return c.List(ctx, list, options)
			},
		}).
		Build()
	srv := versionServer(t, reportedVersion)
	return &Reconciler{
		Client:    fc,
		APIReader: fc,
		Scheme:    s,
		NewAPIClient: func(context.Context, client.Client, client.Reader, *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
			return pocketid.NewClient(srv.URL, pid.WithAPIKey("test-api-key"))
		},
		Exit: func(int) { panic(errHalted) },
	}
}

func managedInstance(image string) *pocketidinternalv1alpha1.PocketIDInstance {
	inst := minimalInstance()
	inst.Namespace = "default"
	inst.Spec.Image = image
	return inst
}

// A managed instance running a too-old pocket-id must still get its Deployment patched
// with the new spec.image before the operator halts. Otherwise bumping spec.image could
// never take effect: the operator is the only thing that writes the Deployment, so a halt
// that preempted the workload apply would wedge the instance on the unsupported version
// with no way out through the CR.
func TestReconcile_AppliesImageBeforeHaltingOnOldVersion(t *testing.T) {
	ctx := context.Background()
	const newImage = "ghcr.io/pocket-id/pocket-id:v3.3.0"

	inst := managedInstance(newImage)
	r := newManagedReconciler(t, inst, "2.19.2")

	if !runReconcile(t, r, inst) {
		t.Error("expected the operator to halt on an unsupported version")
	}

	deploy := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Name: inst.Name, Namespace: inst.Namespace}, deploy); err != nil {
		t.Fatalf("deployment was never applied, so bumping spec.image could not recover: %v", err)
	}
	got := deploy.Spec.Template.Spec.Containers[0].Image
	if got != newImage {
		t.Errorf("deployment image = %q, want %q; the halt preempted the workload apply", got, newImage)
	}
}

// Once the rollout lands and the instance reports a supported version, reconciles proceed
// without halting. This is the other half of the recovery path. Mid-rollout an old pod may
// still answer the version check, so the version is cleared until every pod runs the new template.
func TestReconcile_NoHaltOnceVersionIsSupported(t *testing.T) {
	ctx := context.Background()

	inst := managedInstance("ghcr.io/pocket-id/pocket-id:v3.3.0")
	r := newManagedReconciler(t, inst, "3.0.0")

	reconcileWith := func(replicas, updated int32, want string) {
		t.Helper()
		deploy := &appsv1.Deployment{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(inst), deploy); err == nil {
			deploy.Status.Replicas, deploy.Status.UpdatedReplicas = replicas, updated
			if err := r.Status().Update(ctx, deploy); err != nil {
				t.Fatalf("update deployment status: %v", err)
			}
		}
		if runReconcile(t, r, inst) {
			t.Error("a supported version must not halt")
		}
		got := &pocketidinternalv1alpha1.PocketIDInstance{}
		if err := r.Get(ctx, client.ObjectKeyFromObject(inst), got); err != nil {
			t.Fatalf("get instance: %v", err)
		}
		if got.Status.Version != want {
			t.Errorf("status.version = %q, want %q", got.Status.Version, want)
		}
	}

	reconcileWith(1, 1, "3.0.0")
	reconcileWith(2, 1, "")
	reconcileWith(1, 1, "3.0.0")
}

// External instances have no operator-managed workload, so the halt is the whole story:
// the user must upgrade pocket-id out of band. Recorded so the asymmetry is deliberate.
func TestReconcileExternal_HaltsOnOldVersionWithNoWorkloadToPatch(t *testing.T) {
	ctx := context.Background()
	srv := versionServer(t, "2.19.2")

	halted := 0
	inst := newExternalInstance(srv.URL)
	r := newReconcilerFor(t, inst, apiKeySecret())
	r.Exit = func(int) { halted++ }

	if _, err := r.reconcileExternal(ctx, inst); err != nil {
		t.Fatalf("reconcileExternal: %v", err)
	}

	if halted != 1 {
		t.Errorf("halt count = %d, want 1", halted)
	}

	// The detected version is persisted before halting so operators can see why.
	got := &pocketidinternalv1alpha1.PocketIDInstance{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(inst), got); err != nil {
		t.Fatalf("get instance: %v", err)
	}
	if got.Status.Version != "2.19.2" {
		t.Errorf("status.version = %q, want %q", got.Status.Version, "2.19.2")
	}
}

// writeCountingServer serves a fixed currentVersion and counts every request that isn't a
// GET, standing in for a running pocket-id that the operator might write to.
func writeCountingServer(t *testing.T, version string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var writes atomic.Int32
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"currentVersion":"` + version + `"}`))
	}))
	srv.Start()
	return srv, &writes
}

// The version gate exists to stop writes through an incompatible API, so the built-in API's
// CIMD access must not be written before an unsupported version halts the operator.
func TestReconcile_NoAPIWriteBeforeHaltingOnUnsupportedVersion(t *testing.T) {
	for _, tc := range []struct {
		version   string
		wantHalt  bool
		wantWrite bool
	}{
		{version: "2.19.2", wantHalt: true},
		{version: "3.0.0", wantWrite: true}, // proves the test would see the write
	} {
		t.Run("managed "+tc.version, func(t *testing.T) {
			inst := managedInstance(DefaultPocketIDImage)
			inst.Spec.BuiltInAPI = &pocketidinternalv1alpha1.BuiltInAPIConfig{}
			r := newManagedReconciler(t, inst, tc.version)
			srv, writes := writeCountingServer(t, tc.version)
			r.NewAPIClient = func(context.Context, client.Client, client.Reader, *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
				return pocketid.NewClient(srv.URL, pid.WithAPIKey("test-api-key"))
			}

			if got := runReconcile(t, r, inst); got != tc.wantHalt {
				t.Errorf("halted = %v, want %v", got, tc.wantHalt)
			}
			if got := writes.Load() > 0; got != tc.wantWrite {
				t.Errorf("wrote to the API = %v, want %v", got, tc.wantWrite)
			}
		})

		t.Run("external "+tc.version, func(t *testing.T) {
			srv, writes := writeCountingServer(t, tc.version)
			inst := newExternalInstance(srv.URL)
			inst.Spec.BuiltInAPI = &pocketidinternalv1alpha1.BuiltInAPIConfig{}
			r := newReconcilerFor(t, inst, apiKeySecret())
			r.Exit = func(int) { panic(errHalted) }

			if got := runReconcile(t, r, inst); got != tc.wantHalt {
				t.Errorf("halted = %v, want %v", got, tc.wantHalt)
			}
			if got := writes.Load() > 0; got != tc.wantWrite {
				t.Errorf("wrote to the API = %v, want %v", got, tc.wantWrite)
			}
		})
	}
}

// Dependents wait on the version, so a failed fetch retries at the short interval, not the resync.
func TestReconcile_RetriesFailedVersionFetch(t *testing.T) {
	inst := managedInstance(DefaultPocketIDImage)
	r := newManagedReconciler(t, inst, "")
	srv := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	srv.Start()
	r.NewAPIClient = func(context.Context, client.Client, client.Reader, *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
		return pocketid.NewClient(srv.URL, pid.WithAPIKey("test-api-key"))
	}

	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(inst)})
	if err != nil || result.RequeueAfter != common.Requeue {
		t.Errorf("Reconcile = %+v, %v; want a %s requeue", result, err, common.Requeue)
	}
}
