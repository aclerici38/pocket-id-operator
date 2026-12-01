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
	"crypto/tls"
	"flag"
	"os"
	"time"

	// Embed the Go timezone database so the operator works in distroless images
	// where /usr/share/zoneinfo is absent. Required for cron window expressions
	// when operator.timezone (TZ env var) is set to a non-UTC zone.
	_ "time/tzdata"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"go.uber.org/zap/zapcore"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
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

// nolint:gocyclo
func main() {
	var metricsAddr string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var enableLeaderElection bool
	var probeAddr string
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	opts := zap.Options{
		Development: true,
		Level:       zapcore.Level(0), // info by default; use --zap-log-level=debug for V(1)
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	cfg := ctrl.GetConfigOrDie()

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.22.4/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: false,
	}

	managedBySelector := labels.SelectorFromSet(labels.Set{
		common.ManagedByLabelKey: common.ManagedByLabelValue,
	})
	byObject := map[client.Object]cache.ByObject{
		&appsv1.Deployment{}:            {Label: managedBySelector},
		&appsv1.StatefulSet{}:           {Label: managedBySelector},
		&corev1.Service{}:               {Label: managedBySelector},
		&corev1.PersistentVolumeClaim{}: {Label: managedBySelector},
		&corev1.Secret{}:                {Label: managedBySelector},
	}
	// Gateway API is optional. Caching or watching HTTPRoute without its CRD stops the manager
	// starting, so HTTPRoutes are only managed when the CRD is installed at startup.
	gatewayAPI, err := servesHTTPRoute(cfg)
	if err != nil {
		setupLog.Error(err, "unable to discover Gateway API")
		os.Exit(1)
	}
	if gatewayAPI {
		byObject[&gatewayv1.HTTPRoute{}] = cache.ByObject{Label: managedBySelector}
	} else {
		setupLog.Info("Gateway API HTTPRoute CRD not installed; restart the operator after installing it")
	}
	cacheOptions := cache.Options{
		ByObject: byObject,
	}

	// Every controller runs one worker, so a Pocket-ID that accepts a request and never answers
	// would stall its kind for every instance. Longer than oidcclient's 30s SCIM sync.
	const reconcileTimeout = 60 * time.Second

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme:                 scheme,
		Cache:                  cacheOptions,
		Controller:             config.Controller{ReconciliationTimeout: reconcileTimeout},
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "a806767b.pocketid.internal",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	if err := (&instance.Reconciler{
		Client:     mgr.GetClient(),
		APIReader:  mgr.GetAPIReader(),
		Scheme:     mgr.GetScheme(),
		GatewayAPI: gatewayAPI,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDInstance")
		os.Exit(1)
	}
	if err := (&user.Reconciler{
		Client:         mgr.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDUser")
		os.Exit(1)
	}
	if err := (&oidcclient.Reconciler{
		Client:                   mgr.GetClient(),
		BaseReconciler:           common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:                mgr.GetAPIReader(),
		Scheme:                   mgr.GetScheme(),
		DefaultAutoGenerateLogos: os.Getenv("AUTOGENERATE_LOGOS") != "false",
		DefaultLogoTemplate:      os.Getenv("DEFAULT_LOGO_URL"),
		DefaultDarkLogoTemplate:  os.Getenv("DEFAULT_DARK_LOGO_URL"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDOIDCClient")
		os.Exit(1)
	}
	if err := (&usergroup.Reconciler{
		Client:         mgr.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDUserGroup")
		os.Exit(1)
	}
	if err := (&pocketidapi.Reconciler{
		Client:         mgr.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDAPI")
		os.Exit(1)
	}
	if err := (&customscope.Reconciler{
		Client:         mgr.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDCustomScope")
		os.Exit(1)
	}
	if err := (&claimmappingpolicy.Reconciler{
		Client:         mgr.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: mgr.GetClient(), APIReader: mgr.GetAPIReader()},
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "PocketIDClaimMappingPolicy")
		os.Exit(1)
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

// servesHTTPRoute reports whether the cluster serves the Gateway API HTTPRoute kind. Only a
// no-match error means it is absent; any other error is returned so a transient failure can't
// leave HTTPRoutes disabled until the next restart.
func servesHTTPRoute(cfg *rest.Config) (bool, error) {
	httpClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return false, err
	}
	mapper, err := apiutil.NewDynamicRESTMapper(cfg, httpClient)
	if err != nil {
		return false, err
	}
	gvk, err := apiutil.GVKForObject(&gatewayv1.HTTPRoute{}, scheme)
	if err != nil {
		return false, err
	}
	_, err = mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if meta.IsNoMatchError(err) {
		return false, nil
	}
	return err == nil, err
}
