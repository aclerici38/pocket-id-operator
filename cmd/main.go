/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"flag"
	"os"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"time"

	// Embed the Go timezone database so the operator works in distroless images
	// where /usr/share/zoneinfo is absent. Required for cron window expressions
	// when operator.timezone (TZ env var) is set to a non-UTC zone.
	_ "time/tzdata"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"go.uber.org/zap/zapcore"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	pocketidapi "github.com/aclerici38/pocket-id-operator/internal/controller/api"
	"github.com/aclerici38/pocket-id-operator/internal/controller/claimmappingpolicy"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	"github.com/aclerici38/pocket-id-operator/internal/controller/customscope"
	"github.com/aclerici38/pocket-id-operator/internal/controller/instance"
	"github.com/aclerici38/pocket-id-operator/internal/controller/oidcclient"
	"github.com/aclerici38/pocket-id-operator/internal/controller/user"
	"github.com/aclerici38/pocket-id-operator/internal/controller/usergroup"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(pocketidinternalv1alpha1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {
	// The operator is I/O-bound and needs a few millicores, so one P is plenty. Go would otherwise
	// size per-P caches and GC workers for every node core. GOGC 50 keeps the heap closer to the
	// live set. The standard GOMAXPROCS and GOGC env vars still override both.
	if os.Getenv("GOMAXPROCS") == "" {
		goruntime.GOMAXPROCS(1)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	var metricsAddr string
	var enableLeaderElection bool
	var probeAddr string
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	enableWorkloads := flag.Bool("enable-workloads", true, "")
	enablePersistentVolumeClaims := flag.Bool("enable-persistent-volume-claims", true, "")
	enableHTTPRoutes := flag.Bool("enable-http-routes", true, "")
	enablePodDisruptionBudgets := flag.Bool("enable-pod-disruption-budgets", true, "")
	enableSecretsCreate := flag.Bool("enable-secrets-create", true, "")
	namespaceList := flag.String("namespaces", "", "Comma-separated namespaces to limit the operator to.")
	workloadNamespaceList := flag.String("workload-namespaces", "",
		"Comma-separated namespaces to limit deploying Pocket-ID to. Defaults to --namespaces.")
	opts := zap.Options{
		Level: zapcore.Level(0), // info by default; use --zap-log-level=debug for V(1)
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	if err := common.LoadResyncInterval(); err != nil {
		setupLog.Error(err, "invalid resync interval")
		os.Exit(1)
	}

	disabled := common.DisabledFeatures{
		Workloads:              !*enableWorkloads,
		PersistentVolumeClaims: !*enablePersistentVolumeClaims,
		HTTPRoutes:             !*enableHTTPRoutes,
		PodDisruptionBudgets:   !*enablePodDisruptionBudgets,
		SecretsCreate:          !*enableSecretsCreate,
	}
	// A deployed instance reads its static API key from a Secret the operator writes.
	if disabled.SecretsCreate && !disabled.Workloads {
		setupLog.Error(nil, "--enable-secrets-create=false requires --enable-workloads=false")
		os.Exit(1)
	}

	namespaces := strings.Fields(strings.ReplaceAll(*namespaceList, ",", " "))
	workloadNamespaces := strings.Fields(strings.ReplaceAll(*workloadNamespaceList, ",", " "))
	cfg := ctrl.GetConfigOrDie()
	// In-cluster traffic gains nothing from gzip, and every watch would hold its own decompressor.
	cfg.DisableCompression = true

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'.
	// More info: https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: false,
	}

	// Gateway API is optional. Caching or watching HTTPRoute without its CRD stops the manager
	// starting, so HTTPRoutes are only managed when the CRD is installed at startup. The instance
	// controller restarts the operator once it is installed and a route is enabled.
	gatewayAPI, err := servesHTTPRoute(cfg)
	if err != nil {
		setupLog.Error(err, "unable to discover Gateway API")
		os.Exit(1)
	}
	if !gatewayAPI {
		setupLog.Info("Gateway API HTTPRoute CRD not installed; HTTPRoutes are disabled until it is")
	}

	// Every controller runs one worker, so a Pocket-ID that accepts a request and never answers
	// would stall its kind for every instance. Longer than oidcclient's 30s SCIM sync.
	const reconcileTimeout = 60 * time.Second

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  common.ManagerCacheOptions(gatewayAPI, namespaces, workloadNamespaces),
		Client:                 common.ManagerClientOptions(),
		Controller:             config.Controller{ReconciliationTimeout: reconcileTimeout},
		Metrics:                metricsServerOptions,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "a806767b.pocketid.internal",
		// Safe because main exits as soon as the manager stops.
		LeaderElectionReleaseOnCancel: true,
		// Renew every 15s, not every 2s. A rollout still hands over on release; only a crash waits out the lease.
		LeaseDuration: new(60 * time.Second),
		RenewDeadline: new(40 * time.Second),
		RetryPeriod:   new(15 * time.Second),
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Without access to a namespace its cache never syncs, and the manager would wait for it forever.
	err = common.CheckNamespaces(context.Background(), mgr.GetAPIReader(), namespaces, workloadNamespaces)
	if err != nil {
		setupLog.Error(err, "unable to access a configured namespace, check that it exists")
		os.Exit(1)
	}

	if err := common.AddIndexes(context.Background(), mgr.GetFieldIndexer()); err != nil {
		setupLog.Error(err, "unable to add field indexes")
		os.Exit(1)
	}
	base := common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader(), Disabled: disabled}
	for _, c := range []struct {
		kind       string
		reconciler interface{ SetupWithManager(ctrl.Manager) error }
	}{
		{"PocketIDInstance", &instance.Reconciler{
			Client:     mgr.GetClient(),
			APIReader:  mgr.GetAPIReader(),
			Scheme:     mgr.GetScheme(),
			GatewayAPI: gatewayAPI,
			Disabled:   disabled,

			WorkloadNamespaces: workloadNamespaces,
		}},
		{"PocketIDUser", &user.Reconciler{BaseReconciler: base}},
		{"PocketIDOIDCClient", &oidcclient.Reconciler{
			BaseReconciler:           base,
			DefaultAutoGenerateLogos: os.Getenv("AUTOGENERATE_LOGOS") != "false",
			DefaultLogoTemplate:      os.Getenv("DEFAULT_LOGO_URL"),
			DefaultDarkLogoTemplate:  os.Getenv("DEFAULT_DARK_LOGO_URL"),
		}},
		{"PocketIDUserGroup", &usergroup.Reconciler{BaseReconciler: base}},
		{"PocketIDAPI", &pocketidapi.Reconciler{BaseReconciler: base}},
		{"PocketIDCustomScope", &customscope.Reconciler{BaseReconciler: base}},
		{"PocketIDClaimMappingPolicy", &claimmappingpolicy.Reconciler{BaseReconciler: base}},
	} {
		if err := c.reconciler.SetupWithManager(mgr); err != nil {
			setupLog.Error(err, "unable to create controller", "controller", c.kind)
			os.Exit(1)
		}
	}
	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to set up ready check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}

// servesHTTPRoute reports whether the cluster serves the Gateway API HTTPRoute kind.
func servesHTTPRoute(cfg *rest.Config) (bool, error) {
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return false, err
	}
	mapper, err := apiutil.NewDynamicRESTMapper(cfg, httpClient)
	if err != nil {
		return false, err
	}
	return instance.ServesHTTPRoute(mapper)
}
