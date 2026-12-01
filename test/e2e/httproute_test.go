//go:build e2e

package e2e

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/aclerici38/pocket-id-operator/test/utils"
)

// Serial because the operator restarts, which would stall every spec running alongside it.
var _ = Describe("HTTPRoute", Serial, Ordered, func() {
	const (
		// Its own instance: toggling a route rewrites TRUST_PROXY on the Deployment, which
		// rolls the pod. Doing that to the shared instance would restart the Pocket-ID every
		// other spec is talking to — and with no persistence configured, a restart takes its
		// database with it.
		routeInstance   = "httproute-test-instance"
		routeName       = "httproute-test-instance-route"
		initialHostname = "route.e2e.example.com"
		updatedHostname = "route-updated.e2e.example.com"
	)

	routeInstanceLabels := map[string]string{"e2e-instance": "httproute"}

	setInstanceRoute := func(enabled bool, hostnames []string) {
		quotedHostnames := make([]string, 0, len(hostnames))
		for _, hostname := range hostnames {
			quotedHostnames = append(quotedHostnames, fmt.Sprintf("%q", hostname))
		}

		patch := fmt.Sprintf(
			`{"spec":{"route":{"enabled":%t,"name":"%s","parentRefs":[{"group":"gateway.networking.k8s.io","kind":"Gateway","name":"gateway"}],"hostnames":[%s]}}}`,
			enabled,
			routeName,
			strings.Join(quotedHostnames, ","),
		)

		err := patchObject("pocketidinstance", routeInstance, instanceNS, patch)
		Expect(err).NotTo(HaveOccurred())
	}

	operatorControllerPodName := func() string {
		return getFieldBySelector("pod", namespace, "control-plane=controller-manager", ".metadata.name")
	}

	installGatewayHTTPRouteCRD := func() {
		gatewayCRDPath, err := gatewayAPIHTTPRouteCRDPath()
		Expect(err).NotTo(HaveOccurred())

		cmd := exec.Command("kubectl", "apply", "-f", gatewayCRDPath)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
	}

	uninstallGatewayHTTPRouteCRD := func() {
		gatewayCRDPath, err := gatewayAPIHTTPRouteCRDPath()
		Expect(err).NotTo(HaveOccurred())

		cmd := exec.Command("kubectl", "delete", "--ignore-not-found", "-f", gatewayCRDPath)
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
	}

	// Restores the suite's baseline of an operator started without the CRD.
	restartOperator := func() {
		cmd := exec.Command("kubectl", "rollout", "restart", "deployment/pocket-id-operator", "-n", namespace)
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
		cmd = exec.Command("kubectl", "rollout", "status", "deployment/pocket-id-operator", "-n", namespace, "--timeout=2m")
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
	}

	BeforeAll(func() {
		uninstallGatewayHTTPRouteCRD()
		createInstanceAndWaitReady(InstanceOptions{
			Name:   routeInstance,
			Labels: routeInstanceLabels,
		})
		setInstanceRoute(false, nil)
		waitForResourceDeleted("httproute", routeName, instanceNS)
	})

	cleanupAfterAll(func() {
		uninstallGatewayHTTPRouteCRD()
		restartOperator()
		_ = deleteObjectAndWait("pocketidinstance", routeInstance, instanceNS, 2*time.Minute)
	})

	It("should log an error when route is enabled without Gateway API CRDs", func() {
		setInstanceRoute(true, []string{initialHostname})

		Eventually(func(g Gomega) {
			podName := operatorControllerPodName()
			g.Expect(podName).NotTo(BeEmpty())

			logs := podLogs(podName, namespace)
			g.Expect(logs).To(ContainSubstring("httproute is enabled but Gateway API CRDs are not installed"))

			g.Expect(objectExists("httproute", routeName, instanceNS)).To(BeFalse(),
				"no HTTPRoute should exist while the Gateway API CRDs are absent")
		}).Should(Succeed())
	})

	// The route is still enabled, so the operator restarts itself to pick up the CRD.
	It("should create, update, and delete HTTPRoute after installing the CRD", func() {
		installGatewayHTTPRouteCRD()
		setInstanceRoute(true, []string{updatedHostname})

		Eventually(func(g Gomega) {
			name := getField("httproute", routeName, instanceNS, ".metadata.name")
			g.Expect(name).To(Equal(routeName))

			backendName := getField("httproute", routeName, instanceNS, ".spec.rules[0].backendRefs[0].name")
			g.Expect(backendName).To(Equal(routeInstance))

			backendPort := getField("httproute", routeName, instanceNS, ".spec.rules[0].backendRefs[0].port")
			g.Expect(backendPort).To(Equal("1411"))

			hostname := getField("httproute", routeName, instanceNS, ".spec.hostnames[0]")
			g.Expect(hostname).To(Equal(updatedHostname))
		}).Should(Succeed())

		setInstanceRoute(true, []string{initialHostname})
		Eventually(func(g Gomega) {
			hostname := getField("httproute", routeName, instanceNS, ".spec.hostnames[0]")
			g.Expect(hostname).To(Equal(initialHostname))
		}).Should(Succeed())

		setInstanceRoute(false, nil)
		waitForResourceDeleted("httproute", routeName, instanceNS)
	})
})
