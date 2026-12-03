//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Each workload type gets its own container, instance and database, so the two run in parallel.
// They're the suite's longest containers, so they're scheduled first: started last, either would
// keep the suite running on its own.
var _ = Describe("PocketIDInstance High Availability with a Deployment", Ordered, SpecPriority(1), func() {
	describeHA("Deployment")
})

var _ = Describe("PocketIDInstance High Availability with a StatefulSet", Ordered, SpecPriority(1), func() {
	describeHA("StatefulSet")
})

func describeHA(workload string) {
	kind := strings.ToLower(workload)
	name := "ha-" + kind

	BeforeAll(func() {
		cleanupDeferred(func() {
			_ = deleteObjectAndWait("pocketidinstance", name, instanceNS, 60*time.Second)
			deleteObject("pod", name+"-db", instanceNS)
		})

		By("deploying the Postgres database the replicas share")
		applyYAML(fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: %s
  namespace: %s
spec:
  containers:
  - name: postgres
    image: docker.io/library/postgres:18-alpine
    env:
    - name: POSTGRES_PASSWORD
      value: postgres
    # Over TCP: the entrypoint's init server listens only on the unix socket, and would pass a socket probe.
    readinessProbe:
      exec:
        command: ["pg_isready", "-U", "postgres", "-h", "127.0.0.1"]
`, name+"-db", instanceNS))
		waitForReady("pod", name+"-db", instanceNS)
		// The pod IP is reachable as soon as Postgres is Ready, while a Service can still refuse
		// connections until kube-proxy picks up the endpoint, which restarts the first pod.
		dbIP := getField("pod", name+"-db", instanceNS, ".status.podIP")
		Expect(dbIP).NotTo(BeEmpty())

		// Every step waits on pods starting one after another.
		applyYAML(buildInstanceYAML(InstanceOptions{Name: name, FastProbes: true}) + fmt.Sprintf(`  deploymentType: %s
  replicas: 1
  fileBackend: database
  databaseUrl:
    value: postgres://postgres:postgres@%s:5432/postgres?sslmode=disable
`, workload, dbIP))
		waitForReady("pocketidinstance", name, instanceNS)
	})

	// Every step requires all pods Ready without a restart: Francis turns a pod away while one with a
	// different HA_ENABLED runs, which crash-loops it. Each step also checks which pods were kept or
	// replaced, so a drain that is skipped or one that isn't needed both fail.
	var pods []string
	step := func(patch string, n int, kept bool) {
		GinkgoHelper()
		Expect(patchObject("pocketidinstance", name, instanceNS, `{"spec":`+patch+`}`)).To(Succeed())
		pods = waitForHAPods(name, n, kept, pods)
		waitForReady("pocketidinstance", name, instanceNS)
	}

	It("should start a single pod without HA_ENABLED", func() {
		pods = waitForHAPods(name, 1, false, nil)
		Expect(getField(kind, name, instanceNS, ".spec.replicas")).To(Equal("1"))
		if workload == "Deployment" {
			Expect(getField(kind, name, instanceNS, ".spec.strategy.type")).To(Equal("Recreate"))
		}
	})

	It("should stop the single pod before starting 2 HA replicas", func() {
		Expect(objectExists("poddisruptionbudget", name, instanceNS)).To(BeFalse())
		step(`{"replicas":2}`, 2, false)
		Expect(getField("poddisruptionbudget", name, instanceNS, ".spec.maxUnavailable")).To(Equal("1"))
	})

	It("should delete the PodDisruptionBudget once it is disabled", func() {
		Expect(patchObject("pocketidinstance", name, instanceNS, `{"spec":{"podDisruptionBudget":{"enabled":false}}}`)).To(Succeed())
		Eventually(func() bool { return objectExists("poddisruptionbudget", name, instanceNS) }).Should(BeFalse())
		Expect(patchObject("pocketidinstance", name, instanceNS, `{"spec":{"podDisruptionBudget":null}}`)).To(Succeed())
		Eventually(func() bool { return objectExists("poddisruptionbudget", name, instanceNS) }).Should(BeTrue())
	})

	It("should roll the HA replicas", func() {
		step(`{"annotations":{"e2e/rollout":"1"}}`, 2, false)
	})

	It("should keep a pod when scaling to 1 replica that keeps rolling", func() {
		step(`{"replicas":1,"updateStrategy":"RollingUpdate"}`, 1, true)
		Eventually(func() bool { return objectExists("poddisruptionbudget", name, instanceNS) }).Should(BeFalse())
	})

	// A StatefulSet can't surge, so it stops the pod before starting its replacement.
	It("should replace a single HA pod", func() {
		step(`{"annotations":{"e2e/rollout":"2"}}`, 1, false)
	})

	It("should stop the HA pod before turning HA_ENABLED off again", func() {
		step(`{"updateStrategy":null}`, 1, false)
		if workload == "Deployment" {
			Expect(getField(kind, name, instanceNS, ".spec.strategy.type")).To(Equal("Recreate"))
		}
	})
}

// waitForHAPods waits for exactly n pods of the instance, all Ready without a restart, and returns
// their UIDs. With kept they must all be among prev, otherwise none of them may be.
func waitForHAPods(instance string, n int, kept bool, prev []string) []string {
	GinkgoHelper()
	var uids []string
	Eventually(func(g Gomega) {
		pods := &corev1.PodList{}
		g.Expect(k8sClient.List(context.Background(), pods, client.InNamespace(instanceNS),
			client.MatchingLabels{"app.kubernetes.io/instance": instance})).To(Succeed())
		g.Expect(pods.Items).To(HaveLen(n))
		uids = nil
		for _, pod := range pods.Items {
			g.Expect(pod.Status.ContainerStatuses).To(ConsistOf(
				And(HaveField("Ready", true), HaveField("RestartCount", int32(0)))), pod.Name)
			uids = append(uids, string(pod.UID))
		}
		if kept {
			g.Expect(uids).To(HaveEach(BeElementOf(prev)))
		} else if len(prev) > 0 {
			g.Expect(uids).NotTo(ContainElement(BeElementOf(prev)))
		}
	}, 5*time.Minute).Should(Succeed())
	return uids
}
