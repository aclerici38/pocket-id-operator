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

package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
	// +kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.

var (
	ctx       context.Context
	cancel    context.CancelFunc
	testEnv   *envtest.Environment
	cfg       *rest.Config
	k8sClient client.Client
)

func TestControllers(t *testing.T) {
	RegisterFailHandler(Fail)

	// Shuffle every spec, not just top-level containers, so order dependence fails fast.
	suiteConfig, reporterConfig := GinkgoConfiguration()
	suiteConfig.RandomizeAllSpecs = true
	RunSpecs(t, "Controller Suite", suiteConfig, reporterConfig)
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())

	var err error
	err = pocketidinternalv1alpha1.AddToScheme(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())
	err = gatewayv1.Install(scheme.Scheme)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:scheme

	By("bootstrapping test environment")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join(findModCacheDir("sigs.k8s.io/gateway-api"), "config", "crd", "standard"),
		},
		ErrorIfCRDPathMissing: true,
	}

	// Retrieve the first found binary directory to allow running tests from IDEs
	if getFirstFoundEnvTestBinaryDir() != "" {
		testEnv.BinaryAssetsDirectory = getFirstFoundEnvTestBinaryDir()
	}

	// cfg is defined in this file globally.
	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())

	// Start the controller manager
	k8sManager, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme.Scheme,
		Metrics: metricsserver.Options{
			BindAddress: "0", // Disable metrics server for tests
		},
	})
	Expect(err).NotTo(HaveOccurred())

	// Stands in for a real Pocket-ID API. envtest has no CoreDNS or Service endpoints, so
	// the in-cluster URL the instance reconciler would dial (`*.svc.cluster.local`) is
	// unresolvable; on macOS that name also routes to mDNS and stalls. The instance
	// reconciler is pointed here instead so version reconciliation stays hermetic and fast.
	pocketIDClient := pocketidtest.NewClient(GinkgoTB(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"currentVersion":"2.14.0"}`))
	}))

	err = (&instance.Reconciler{
		Client:     k8sManager.GetClient(),
		APIReader:  k8sManager.GetAPIReader(),
		Scheme:     k8sManager.GetScheme(),
		GatewayAPI: true,
		NewAPIClient: func(context.Context, client.Client, client.Reader, *pocketidinternalv1alpha1.PocketIDInstance) (*pocketid.Client, error) {
			return pocketIDClient, nil
		},
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&user.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&oidcclient.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&usergroup.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&pocketidapi.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&customscope.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	err = (&claimmappingpolicy.Reconciler{
		Client:         k8sManager.GetClient(),
		BaseReconciler: common.BaseReconciler{Client: k8sManager.GetClient(), APIReader: k8sManager.GetAPIReader()},
		APIReader:      k8sManager.GetAPIReader(),
		Scheme:         k8sManager.GetScheme(),
	}).SetupWithManager(k8sManager)
	Expect(err).NotTo(HaveOccurred())

	go func() {
		defer GinkgoRecover()
		err = k8sManager.Start(ctx)
		Expect(err).NotTo(HaveOccurred(), "failed to run manager")
	}()
})

var _ = AfterSuite(func() {
	By("tearing down the test environment")
	cancel()
	err := testEnv.Stop()
	Expect(err).NotTo(HaveOccurred())
})

// getFirstFoundEnvTestBinaryDir locates the first binary in the specified path.
// ENVTEST-based tests depend on specific binaries, usually located in paths set by
// controller-runtime. When running tests directly (e.g., via an IDE) without using
// Makefile targets, the 'BinaryAssetsDirectory' must be explicitly configured.
//
// This function streamlines the process by finding the required binaries, similar to
// setting the 'KUBEBUILDER_ASSETS' environment variable. To ensure the binaries are
// properly set up, run 'mise run setup-envtest' beforehand.

// findModCacheDir returns the on-disk path inside the Go module cache for the given module.
// It runs "go list -m -json <module>" to discover the directory.
func findModCacheDir(module string) string {
	cmd := exec.Command("go", "list", "-m", "-json", module)
	out, err := cmd.Output()
	if err != nil {
		logf.Log.Error(err, "Failed to find module cache dir", "module", module)
		return ""
	}
	var info struct{ Dir string }
	if err := json.Unmarshal(out, &info); err != nil {
		logf.Log.Error(err, "Failed to parse go list output", "module", module)
		return ""
	}
	return info.Dir
}

func getFirstFoundEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		logf.Log.Error(err, "Failed to read directory", "path", basePath)
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(basePath, entry.Name())
		}
	}
	return ""
}
