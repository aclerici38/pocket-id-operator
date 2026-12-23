// Package rbac tests the operator without the RBAC of its optional features.
package rbac

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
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
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		pocketidtest.WriteJSON(w, http.StatusOK, map[string]any{"id": path.Base(r.URL.Path), "username": "alice", "name": "app", "isPublic": true})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func TestExternalOnly(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctrl.SetLogger(zap.New(zap.WriteTo(t.Output())))

	root := filepath.Join("..", "..", "..")
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join(root, "config", "crd", "bases")},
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
	must(v1alpha1.AddToScheme(scheme))
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	must(err)

	operatorCfg, err := commontest.OperatorConfig(ctx, env, admin, filepath.Join(root, "config", "rbac", "role.yaml"),
		"pocket-id-operator-workloads-role",
		"pocket-id-operator-persistentvolumeclaims-role",
		"pocket-id-operator-httproutes-role",
		"pocket-id-operator-poddisruptionbudgets-role",
		"pocket-id-operator-secrets-create-role",
		"pocket-id-operator-configmap-refs-role",
	)
	must(err)
	disabled := common.DisabledFeatures{Workloads: true, SecretsCreate: true}

	mgr, err := ctrl.NewManager(operatorCfg, ctrl.Options{
		Scheme:  scheme,
		Cache:   common.ManagerCacheOptions(false),
		Client:  common.ManagerClientOptions(),
		Metrics: metricsserver.Options{BindAddress: "0"},
		// A cached read of a forbidden kind blocks until the reconcile times out.
		Controller: config.Controller{CacheSyncTimeout: 10 * time.Second, ReconciliationTimeout: 5 * time.Second},
	})
	must(err)
	must(common.AddIndexes(ctx, mgr.GetFieldIndexer()))
	base := common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Disabled: disabled}
	must((&instance.Reconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Scheme: scheme, Disabled: disabled}).SetupWithManager(mgr))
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

	external := &metav1.LabelSelector{MatchLabels: map[string]string{"external": "true"}}
	object := func(name string) metav1.ObjectMeta { return metav1.ObjectMeta{Name: name, Namespace: "default"} }
	adopted := object("external")
	adopted.Labels = external.MatchLabels
	must(admin.Create(ctx, &corev1.Secret{ObjectMeta: object("admin-token"), StringData: map[string]string{"token": "key"}}))

	const id = "18f3c2f6-2c4b-4f26-9d1c-4b7f6e0a1b2c"
	for _, tc := range []struct {
		obj    common.ConditionedResource
		reason string
	}{
		{&v1alpha1.PocketIDInstance{ObjectMeta: adopted, Spec: v1alpha1.PocketIDInstanceSpec{External: &v1alpha1.ExternalInstanceConfig{
			URL:             fakePocketID(t),
			APIKeySecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "admin-token"}, Key: "token"},
		}}}, "Ready"},
		{&v1alpha1.PocketIDInstance{ObjectMeta: object("deployed"), Spec: v1alpha1.PocketIDInstanceSpec{
			EncryptionKey: &v1alpha1.SensitiveValue{Value: "0123456789abcdef"},
		}}, "WorkloadsDisabled"},
		{&v1alpha1.PocketIDUser{ObjectMeta: object("alice"), Spec: v1alpha1.PocketIDUserSpec{
			InstanceSelector: external, UserID: id,
		}}, "Reconciled"},
		{&v1alpha1.PocketIDOIDCClient{ObjectMeta: object("app"), Spec: v1alpha1.PocketIDOIDCClientSpec{
			InstanceSelector: external, ClientID: "app", IsPublic: true, Secret: &v1alpha1.OIDCClientSecretSpec{Enabled: new(false)},
		}}, "Reconciled"},
		{&v1alpha1.PocketIDOIDCClient{ObjectMeta: object("app-with-secret"), Spec: v1alpha1.PocketIDOIDCClientSpec{
			InstanceSelector: external, ClientID: "app-with-secret", IsPublic: true,
		}}, "SecretsCreateDisabled"},
	} {
		must(admin.Create(ctx, tc.obj))
		reason := func() string {
			must(admin.Get(ctx, client.ObjectKeyFromObject(tc.obj), tc.obj))
			if ready := meta.FindStatusCondition(*tc.obj.GetConditions(), "Ready"); ready != nil {
				return ready.Reason + ": " + ready.Message
			}
			return ""
		}
		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 30*time.Second, true, func(context.Context) (bool, error) {
			return strings.HasPrefix(reason(), tc.reason+":"), nil
		}); err != nil {
			t.Fatalf("%T %s: Ready = %q, want reason %s", tc.obj, tc.obj.GetName(), reason(), tc.reason)
		}
	}

	// Deleting them must not need the Secrets either.
	for _, obj := range []client.Object{&v1alpha1.PocketIDUser{ObjectMeta: object("alice")}, &v1alpha1.PocketIDOIDCClient{ObjectMeta: object("app")}} {
		must(admin.Delete(ctx, obj))
		if err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 20*time.Second, true, func(context.Context) (bool, error) {
			err := admin.Get(ctx, client.ObjectKeyFromObject(obj), obj)
			return err != nil, client.IgnoreNotFound(err)
		}); err != nil {
			t.Errorf("%T %s was not deleted: %v", obj, obj.GetName(), err)
		}
	}

	secrets := &corev1.SecretList{}
	must(admin.List(ctx, secrets, client.InNamespace("default")))
	if len(secrets.Items) != 1 {
		t.Errorf("got %d Secrets, want only the admin token", len(secrets.Items))
	}
}
