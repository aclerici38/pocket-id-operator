// Package rbac tests the operator with limited namespaces, or without the RBAC of its optional features.
package rbac

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common/commontest"
	"github.com/aclerici38/pocket-id-operator/internal/controller/instance"
	"github.com/aclerici38/pocket-id-operator/internal/controller/oidcclient"
	"github.com/aclerici38/pocket-id-operator/internal/controller/user"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

// fakePocketID holds whatever user or client is asked for, so the custom resources adopt it.
func fakePocketID(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	reply := func(pattern string, status int, body any) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) { pocketidtest.WriteJSON(w, status, body) })
	}
	reply("GET /api/version/current", http.StatusOK, map[string]any{"currentVersion": common.MinimumSupportedPocketIDVersion})
	reply("PUT /api/admin/custom-claims/", http.StatusOK, []any{})
	reply("GET /api/admin/api-access/", http.StatusOK, []any{})
	reply("GET /api/admin/oidc/clients/{id}/scim-service-provider", http.StatusNotFound, pocketidtest.Problem("", "not found"))
	mux.HandleFunc("POST /api/admin/clients/{id}/secrets", func(http.ResponseWriter, *http.Request) {
		t.Error("minted a client secret that can't be stored")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		pocketidtest.WriteJSON(w, http.StatusOK, map[string]any{"id": path.Base(r.URL.Path), "username": "alice", "name": "app"})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func TestMain(m *testing.M) {
	ctrl.SetLogger(zap.New(zap.WriteTo(os.Stdout)))
	os.Exit(m.Run())
}

// must returns a function that fails the test on an error.
func must(t *testing.T) func(error) {
	t.Helper()
	return func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
}

// workloadRoles are the roles the chart only binds in features.workloads.namespaces.
var workloadRoles = []string{
	"pocket-id-operator-workloads-role",
	"pocket-id-operator-persistentvolumeclaims-role",
	"pocket-id-operator-httproutes-role",
	"pocket-id-operator-poddisruptionbudgets-role",
}

// startOperator runs the operator with its roles bound as in commontest.OperatorConfig, on an API server
// that also has the namespaces team and other. It returns an admin client and the operator's own reader.
func startOperator(
	t *testing.T, disabled common.DisabledFeatures, namespaces, workloadNamespaces []string, namespacesFor func(role string) []string,
) (client.Client, client.Reader) {
	t.Helper()
	ctx, must := t.Context(), must(t)
	root := filepath.Join("..", "..", "..")
	gatewayAPI, err := commontest.ModuleDir("sigs.k8s.io/gateway-api")
	must(err)
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(root, "config", "crd", "bases"), filepath.Join(gatewayAPI, "config", "crd", "standard")},
		ErrorIfCRDPathMissing: true,
	}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		if dirs, _ := filepath.Glob(filepath.Join(root, "bin", "k8s", "*")); len(dirs) > 0 {
			env.BinaryAssetsDirectory = dirs[0]
		}
	}
	cfg, err := env.Start()
	must(err)
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	must(clientgoscheme.AddToScheme(scheme))
	must(gatewayv1.Install(scheme))
	must(v1alpha1.AddToScheme(scheme))
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	must(err)
	for _, name := range []string{"team", "other"} {
		must(admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}))
	}

	operatorCfg, err := commontest.OperatorConfig(ctx, env, admin, filepath.Join(root, "config", "rbac", "role.yaml"), namespacesFor)
	must(err)
	mgr, err := ctrl.NewManager(operatorCfg, ctrl.Options{
		Scheme:  scheme,
		Cache:   common.ManagerCacheOptions(true, namespaces, workloadNamespaces),
		Client:  common.ManagerClientOptions(),
		Metrics: metricsserver.Options{BindAddress: "0"},
		// A cached read of a forbidden kind blocks until the reconcile times out.
		Controller: config.Controller{
			CacheSyncTimeout: 10 * time.Second, ReconciliationTimeout: 5 * time.Second, SkipNameValidation: new(true),
		},
	})
	must(err)
	must(common.CheckNamespaces(ctx, mgr.GetAPIReader(), namespaces, workloadNamespaces))
	must(common.AddIndexes(ctx, mgr.GetFieldIndexer()))
	base := common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Disabled: disabled}
	must((&instance.Reconciler{
		Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, GatewayAPI: true,
		Disabled: disabled, WorkloadNamespaces: workloadNamespaces,
	}).SetupWithManager(mgr))
	must((&user.Reconciler{BaseReconciler: base}).SetupWithManager(mgr))
	must((&oidcclient.Reconciler{BaseReconciler: base}).SetupWithManager(mgr))
	stopped := make(chan error, 1)
	go func() { stopped <- mgr.Start(ctx) }()
	// Runs before the API server stops.
	t.Cleanup(func() {
		if err := <-stopped; err != nil {
			t.Errorf("manager: %v", err)
		}
	})
	return admin, mgr.GetAPIReader()
}

// createAndWait creates obj and waits for its Ready condition to have reason.
func createAndWait(t *testing.T, admin client.Client, obj common.ConditionedResource, reason string) {
	t.Helper()
	ctx, must := t.Context(), must(t)
	must(admin.Create(ctx, obj))
	var got string
	if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		if err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
			return false, err
		}
		if ready := meta.FindStatusCondition(*obj.GetConditions(), "Ready"); ready != nil {
			got = ready.Reason + ": " + ready.Message
		}
		return strings.HasPrefix(got, reason+":"), nil
	}); err != nil {
		t.Fatalf("%T %s/%s: Ready = %q, want reason %s", obj, obj.GetNamespace(), obj.GetName(), got, reason)
	}
}

var external = &metav1.LabelSelector{MatchLabels: map[string]string{"external": "true"}}

// createExternalInstance creates a Ready external instance that the selector external matches.
func createExternalInstance(t *testing.T, admin client.Client, namespace string) {
	t.Helper()
	must(t)(admin.Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "admin-token", Namespace: namespace}, StringData: map[string]string{"token": "key"},
	}))
	createAndWait(t, admin, &v1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "external", Namespace: namespace, Labels: external.MatchLabels},
		Spec: v1alpha1.PocketIDInstanceSpec{External: &v1alpha1.ExternalInstanceConfig{
			URL:             fakePocketID(t),
			APIKeySecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "admin-token"}, Key: "token"},
		}},
	}, "Ready")
}

func newUser(namespace string) *v1alpha1.PocketIDUser {
	return &v1alpha1.PocketIDUser{ObjectMeta: metav1.ObjectMeta{Name: "alice", Namespace: namespace}, Spec: v1alpha1.PocketIDUserSpec{
		InstanceSelector: external, UserID: "18f3c2f6-2c4b-4f26-9d1c-4b7f6e0a1b2c",
	}}
}

func TestExternalOnly(t *testing.T) {
	t.Parallel()
	ctx, must := t.Context(), must(t)
	namespaces := []string{"default", "team"}
	without := append([]string{"pocket-id-operator-secrets-create-role", "pocket-id-operator-configmap-refs-role"}, workloadRoles...)
	admin, reader := startOperator(t, common.DisabledFeatures{Workloads: true, SecretsCreate: true}, namespaces, nil, func(role string) []string {
		if slices.Contains(without, role) {
			return nil
		}
		return namespaces
	})
	if err := common.CheckNamespaces(ctx, reader, []string{"default", "other"}, nil); err == nil || !strings.Contains(err.Error(), "namespace other:") {
		t.Errorf("CheckNamespaces = %v, want an error naming other", err)
	}

	createExternalInstance(t, admin, "default")
	createAndWait(t, admin, &v1alpha1.PocketIDInstance{
		ObjectMeta: metav1.ObjectMeta{Name: "deployed", Namespace: "default"},
		Spec:       v1alpha1.PocketIDInstanceSpec{EncryptionKey: &v1alpha1.SensitiveValue{Value: "0123456789abcdef"}},
	}, "WorkloadsDisabled")
	alice := newUser("team")
	createAndWait(t, admin, alice, "Reconciled")
	app := &v1alpha1.PocketIDOIDCClient{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default"}, Spec: v1alpha1.PocketIDOIDCClientSpec{
		InstanceSelector: external, ClientID: "app",
	}}
	createAndWait(t, admin, app, "Reconciled")

	// Deleting them must not need the Secrets either.
	for _, obj := range []client.Object{alice, app} {
		must(admin.Delete(ctx, obj))
		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 20*time.Second, true, func(context.Context) (bool, error) {
			err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			return err != nil, client.IgnoreNotFound(err)
		}); err != nil {
			t.Errorf("%T %s was not deleted: %v", obj, obj.GetName(), err)
		}
	}

	secrets := &corev1.SecretList{}
	must(admin.List(ctx, secrets))
	if len(secrets.Items) != 1 {
		t.Errorf("got %d Secrets, want only the admin token", len(secrets.Items))
	}
}
