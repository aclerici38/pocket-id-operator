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
	"encoding/base64"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
	instancectrl "github.com/aclerici38/pocket-id-operator/internal/controller/instance"
)

// Environment variable names used in tests (mirrors instance controller constants)
const (
	envEncryptionKey      = "ENCRYPTION_KEY"
	envDBConnectionString = "DB_CONNECTION_STRING"
	envAppURL             = "APP_URL"
)

var _ = Describe("PocketIDInstance Controller", func() {
	const (
		timeout  = time.Second * 20
		interval = time.Millisecond * 250
	)

	var (
		ctx       context.Context
		namespace string
	)

	BeforeEach(func() {
		ctx = context.Background()
		namespace = defaultNamespace
	})

	// envtest runs no garbage collector, so workloads and Secrets owned by a deleted instance would
	// survive into the next spec that reuses the instance name.
	AfterEach(func() {
		for _, obj := range []client.Object{&appsv1.Deployment{}, &appsv1.StatefulSet{}, &gatewayv1.HTTPRoute{}, &policyv1.PodDisruptionBudget{}, &corev1.Secret{}} {
			Expect(k8sClient.DeleteAllOf(ctx, obj, client.InNamespace(namespace),
				client.MatchingLabels{common.ManagedByLabelKey: common.ManagedByLabelValue})).To(Succeed())
		}
	})

	DescribeTable("Scaling through zero during an HA switch", func(kind string) {
		inst := &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "ha-switch-" + utilrand.String(5), Namespace: namespace},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
				DeploymentType: kind,
				Replicas:       new(int32(0)),
				EncryptionKey:  &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key"},
			},
		}
		Expect(k8sClient.Create(ctx, inst)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, inst)).To(Succeed()) })
		key := client.ObjectKeyFromObject(inst)
		deploy, sts := &appsv1.Deployment{}, &appsv1.StatefulSet{}
		workload, specReplicas, template := client.Object(deploy), &deploy.Spec.Replicas, &deploy.Spec.Template
		if kind == "StatefulSet" {
			workload, specReplicas, template = sts, &sts.Spec.Replicas, &sts.Spec.Template
		}
		// A drain and an intentional stop both apply zero. Wait for this spec's
		// condition so a stale zero from the previous step can't pass the check.
		check := func(replicas int32, reason string, ha bool) {
			GinkgoHelper()
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Get(ctx, key, inst)).To(Succeed())
				ready := meta.FindStatusCondition(inst.Status.Conditions, "Ready")
				g.Expect(ready).NotTo(BeNil())
				g.Expect(ready.ObservedGeneration).To(Equal(inst.Generation))
				g.Expect(ready.Reason).To(Equal(reason))
				g.Expect(k8sClient.Get(ctx, key, workload)).To(Succeed())
				g.Expect(*specReplicas).To(HaveValue(Equal(replicas)))
				env := template.Spec.Containers[0].Env
				if ha {
					g.Expect(env).To(ContainElement(corev1.EnvVar{Name: "HA_ENABLED", Value: "true"}))
				} else {
					g.Expect(env).NotTo(ContainElement(HaveField("Name", "HA_ENABLED")))
				}
			}, timeout, interval).Should(Succeed())
		}
		update := func(spec string) {
			GinkgoHelper()
			Expect(k8sClient.Patch(ctx, inst, client.RawPatch(types.MergePatchType, []byte(`{"spec":`+spec+`}`)))).To(Succeed())
		}

		By("creating a stopped instance and starting directly in HA")
		check(0, "ScaledToZero", false)
		update(`{"replicas":2}`)
		check(2, "Progressing", true)
		// envtest has no workload controller. Keep both old pods around during the switch.
		pods := make([]*corev1.Pod, 2)
		for i := range pods {
			pods[i] = &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{GenerateName: inst.Name + "-", Namespace: namespace, Labels: template.Labels},
				Spec:       template.Spec,
			}
			Expect(k8sClient.Create(ctx, pods[i])).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pods[i]))).To(Succeed()) })
		}

		By("scaling within HA without stopping existing pods")
		update(`{"replicas":3}`)
		check(3, "Progressing", true)
		update(`{"replicas":1,"updateStrategy":"RollingUpdate"}`)
		check(1, "Progressing", true)
		By("interrupting the switch to non-HA with an intentional stop")
		update(`{"updateStrategy":null}`)
		check(0, "Draining", false)
		update(`{"replicas":0}`)
		check(0, "ScaledToZero", false)
		By("changing strategy while stopped without starting a pod")
		update(`{"updateStrategy":"RollingUpdate"}`)
		check(0, "ScaledToZero", true)
		update(`{"updateStrategy":null}`)
		check(0, "ScaledToZero", false)
		By("restoring the default while the last HA pod still exists, even though the template already has HA off")
		Expect(k8sClient.Delete(ctx, pods[0])).To(Succeed())
		update(`{"replicas":null}`)
		check(0, "Draining", false)

		By("recreating a deleted workload at zero until the last old pod exits")
		oldUID := workload.GetUID()
		Expect(k8sClient.Delete(ctx, workload)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, key, workload)).To(Succeed())
			g.Expect(workload.GetUID()).NotTo(Equal(oldUID))
			g.Expect(*specReplicas).To(HaveValue(BeZero()))
		}, timeout, interval).Should(Succeed())
		Expect(k8sClient.Delete(ctx, pods[1])).To(Succeed())
		check(1, "Progressing", false)
	},
		Entry("Deployment", "Deployment"),
		Entry("StatefulSet", "StatefulSet"),
	)

	Context("When creating a PocketIDInstance with Deployment type", func() {
		const instanceName = "test-deployment-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			// Create secret for encryption key
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// Create the Instance
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "Deployment",
					Image:          "ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					AppURL: "https://auth.example.com",
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			// Clean up Instance
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			// Clean up Secret
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should default to one replica, accept zero and reject negative counts", func() {
			Expect(instance.Spec.Replicas).To(HaveValue(Equal(int32(1))))
			patch := func(n int32) error {
				return k8sClient.Patch(ctx, instance, client.RawPatch(types.MergePatchType,
					[]byte(fmt.Sprintf(`{"spec":{"replicas":%d}}`, n))))
			}
			Expect(apierrors.IsInvalid(patch(-1))).To(BeTrue())
			Expect(patch(0)).To(Succeed())
			Eventually(func(g Gomega) {
				deployment := &appsv1.Deployment{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), deployment)).To(Succeed())
				g.Expect(deployment.Spec.Replicas).To(HaveValue(BeZero()))
			}, timeout, interval).Should(Succeed())
		})

		It("Should create a Deployment", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			Expect(deployment.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(deployment.Spec.Template.Spec.Containers[0].Image).To(Equal("ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21"))
			Expect(deployment.Spec.Template.Spec.Containers[0].Name).To(Equal("pocket-id"))

			// Verify owner reference is set
			Expect(deployment.OwnerReferences).To(HaveLen(1))
			Expect(deployment.OwnerReferences[0].Name).To(Equal(instanceName))
		})

		It("Should create a Service", func() {
			service := &corev1.Service{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, service)
			}, timeout, interval).Should(Succeed())

			Expect(service.Spec.Ports).To(HaveLen(1))
			Expect(service.Spec.Ports[0].Port).To(Equal(int32(1411)))
			Expect(service.Spec.Selector["app.kubernetes.io/instance"]).To(Equal(instanceName))

			// Verify owner reference is set
			Expect(service.OwnerReferences).To(HaveLen(1))
			Expect(service.OwnerReferences[0].Name).To(Equal(instanceName))
		})

		It("Should only keep a PodDisruptionBudget while it is enabled above 1 replica", func() {
			key := types.NamespacedName{Name: instanceName, Namespace: namespace}
			update := func(mutate func(*pocketidinternalv1alpha1.PocketIDInstanceSpec)) {
				Eventually(func() error {
					current := &pocketidinternalv1alpha1.PocketIDInstance{}
					if err := k8sClient.Get(ctx, key, current); err != nil {
						return err
					}
					mutate(&current.Spec)
					return k8sClient.Update(ctx, current)
				}, timeout, interval).Should(Succeed())
			}
			pdbExists := func() bool {
				return !apierrors.IsNotFound(k8sClient.Get(ctx, key, &policyv1.PodDisruptionBudget{}))
			}

			By("enabling it with 2 replicas")
			update(func(s *pocketidinternalv1alpha1.PocketIDInstanceSpec) {
				s.Replicas = new(int32(2))
				s.PodDisruptionBudget = &pocketidinternalv1alpha1.PodDisruptionBudgetConfig{Enabled: true}
			})
			pdb := &policyv1.PodDisruptionBudget{}
			Eventually(func() error { return k8sClient.Get(ctx, key, pdb) }, timeout, interval).Should(Succeed())
			Expect(pdb.Spec.MaxUnavailable.IntValue()).To(Equal(1))
			Expect(pdb.Spec.Selector.MatchLabels).To(HaveKeyWithValue("app.kubernetes.io/instance", instanceName))
			Expect(pdb.OwnerReferences).To(HaveLen(1))

			By("scaling to 1 replica")
			update(func(s *pocketidinternalv1alpha1.PocketIDInstanceSpec) { s.Replicas = new(int32(1)) })
			Eventually(pdbExists, timeout, interval).Should(BeFalse())

			By("scaling back to 2 replicas, then disabling it")
			update(func(s *pocketidinternalv1alpha1.PocketIDInstanceSpec) { s.Replicas = new(int32(2)) })
			Eventually(pdbExists, timeout, interval).Should(BeTrue())
			update(func(s *pocketidinternalv1alpha1.PocketIDInstanceSpec) { s.PodDisruptionBudget.Enabled = false })
			Eventually(pdbExists, timeout, interval).Should(BeFalse())
		})

		It("Should set environment variables correctly", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			envVars := deployment.Spec.Template.Spec.Containers[0].Env

			// Check ENCRYPTION_KEY is set from secret
			var encryptionKeyEnv *corev1.EnvVar
			var appURLEnv *corev1.EnvVar
			for i := range envVars {
				if envVars[i].Name == envEncryptionKey {
					encryptionKeyEnv = &envVars[i]
				}
				if envVars[i].Name == envAppURL {
					appURLEnv = &envVars[i]
				}
			}

			Expect(encryptionKeyEnv).NotTo(BeNil())
			Expect(encryptionKeyEnv.ValueFrom).NotTo(BeNil())
			Expect(encryptionKeyEnv.ValueFrom.SecretKeyRef.Name).To(Equal(secret.Name))

			Expect(appURLEnv).NotTo(BeNil())
			Expect(appURLEnv.Value).To(Equal("https://auth.example.com"))
		})
	})

	Context("When creating a PocketIDInstance with HTTPRoute enabled", func() {
		const (
			instanceName = "test-httproute-instance"
			routeName    = "test-httproute-instance-route"
		)

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			group := gatewayv1.Group("gateway.networking.k8s.io")
			kind := gatewayv1.Kind("Gateway")

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "Deployment",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					AppURL: "https://route.example.com",
					Route: &pocketidinternalv1alpha1.HTTPRouteConfig{
						Enabled: true,
						Name:    routeName,
						Labels: map[string]string{
							"custom-label": "custom-value",
						},
						Annotations: map[string]string{
							"custom-annotation": "custom-value",
						},
						ParentRefs: []gatewayv1.ParentReference{
							{
								Group: &group,
								Kind:  &kind,
								Name:  gatewayv1.ObjectName("gateway"),
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create an HTTPRoute from route config", func() {
			httpRoute := &gatewayv1.HTTPRoute{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      routeName,
					Namespace: namespace,
				}, httpRoute)
			}, timeout, interval).Should(Succeed())

			Expect(httpRoute.Spec.ParentRefs).To(HaveLen(1))
			Expect(httpRoute.Spec.ParentRefs[0].Name).To(Equal(gatewayv1.ObjectName("gateway")))
			Expect(httpRoute.Spec.Hostnames).To(ContainElement(gatewayv1.Hostname("route.example.com")))
			Expect(httpRoute.Spec.Rules).To(HaveLen(1))
			Expect(httpRoute.Spec.Rules[0].BackendRefs).To(HaveLen(1))
			Expect(httpRoute.Spec.Rules[0].BackendRefs[0].Name).To(Equal(gatewayv1.ObjectName(instanceName)))
			Expect(httpRoute.Spec.Rules[0].BackendRefs[0].Port).NotTo(BeNil())
			Expect(*httpRoute.Spec.Rules[0].BackendRefs[0].Port).To(Equal(gatewayv1.PortNumber(1411)))
			Expect(httpRoute.Labels).To(HaveKeyWithValue("custom-label", "custom-value"))
			Expect(httpRoute.Annotations).To(HaveKeyWithValue("custom-annotation", "custom-value"))
		})

		It("Should update HTTPRoute when route hostnames change", func() {
			Eventually(func() error {
				current := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, current); err != nil {
					return err
				}

				current.Spec.Route.Hostnames = []gatewayv1.Hostname{gatewayv1.Hostname("custom.route.example.com")}
				return k8sClient.Update(ctx, current)
			}, timeout, interval).Should(Succeed())

			httpRoute := &gatewayv1.HTTPRoute{}
			Eventually(func() []gatewayv1.Hostname {
				if err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      routeName,
					Namespace: namespace,
				}, httpRoute); err != nil {
					return nil
				}
				return httpRoute.Spec.Hostnames
			}, timeout, interval).Should(Equal([]gatewayv1.Hostname{gatewayv1.Hostname("custom.route.example.com")}))
		})

		It("Should recreate a deleted HTTPRoute", func() {
			route := &gatewayv1.HTTPRoute{}
			key := types.NamespacedName{Name: routeName, Namespace: namespace}
			Eventually(func() error { return k8sClient.Get(ctx, key, route) }, timeout, interval).Should(Succeed())
			Expect(k8sClient.Delete(ctx, route)).To(Succeed())

			Eventually(func() types.UID {
				recreated := &gatewayv1.HTTPRoute{}
				_ = k8sClient.Get(ctx, key, recreated)
				return recreated.UID
			}, timeout, interval).ShouldNot(BeElementOf(types.UID(""), route.UID))
		})

		It("Should delete the old HTTPRoute when the route is renamed", func() {
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{Name: routeName, Namespace: namespace}, &gatewayv1.HTTPRoute{})
			}, timeout, interval).Should(Succeed())

			Eventually(func() error {
				current := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, current); err != nil {
					return err
				}
				current.Spec.Route.Name = routeName + "-renamed"
				return k8sClient.Update(ctx, current)
			}, timeout, interval).Should(Succeed())

			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{Name: routeName + "-renamed", Namespace: namespace}, &gatewayv1.HTTPRoute{})
			}, timeout, interval).Should(Succeed())
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{Name: routeName, Namespace: namespace}, &gatewayv1.HTTPRoute{})
				return apierrors.IsNotFound(err)
			}, timeout, interval).Should(BeTrue())
		})

		It("Should keep the old HTTPRoute when the renamed one is rejected", func() {
			key := types.NamespacedName{Name: routeName, Namespace: namespace}
			Eventually(func() error { return k8sClient.Get(ctx, key, &gatewayv1.HTTPRoute{}) }, timeout, interval).Should(Succeed())

			Eventually(func() error {
				current := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, current); err != nil {
					return err
				}
				current.Spec.Route.Name = "Invalid_Name"
				return k8sClient.Update(ctx, current)
			}, timeout, interval).Should(Succeed())

			Consistently(func() error { return k8sClient.Get(ctx, key, &gatewayv1.HTTPRoute{}) }, time.Second*2, interval).Should(Succeed())
		})

		It("Should delete HTTPRoute when route is disabled", func() {
			httpRoute := &gatewayv1.HTTPRoute{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      routeName,
					Namespace: namespace,
				}, httpRoute)
			}, timeout, interval).Should(Succeed())

			Eventually(func() error {
				current := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, current); err != nil {
					return err
				}

				current.Spec.Route.Enabled = false
				return k8sClient.Update(ctx, current)
			}, timeout, interval).Should(Succeed())

			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      routeName,
					Namespace: namespace,
				}, &gatewayv1.HTTPRoute{})
				return apierrors.IsNotFound(err)
			}, timeout, interval).Should(BeTrue())
		})
	})

	Context("When a user-managed HTTPRoute shares the default route name", func() {
		var instanceName string
		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var userRoute *gatewayv1.HTTPRoute

		BeforeEach(func() {
			instanceName = "test-unmanaged-route-" + utilrand.String(5)

			// A user's own HTTPRoute, named like the operator's default
			// (instance.Name) but NOT carrying the managed-by label.
			userRoute = &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: gatewayv1.HTTPRouteSpec{
					Hostnames: []gatewayv1.Hostname{gatewayv1.Hostname("user.example.com")},
				},
			}
			Expect(k8sClient.Create(ctx, userRoute)).To(Succeed())

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// Instance with the operator-managed route disabled.
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "Deployment",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if userRoute != nil {
				_ = k8sClient.Delete(ctx, userRoute)
			}
		})

		It("Should NOT delete the user-managed HTTPRoute it does not own", func() {
			route := &gatewayv1.HTTPRoute{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, route)
			}, time.Second*2, interval).Should(Succeed())

			Expect(route.Labels).NotTo(HaveKeyWithValue(common.ManagedByLabelKey, common.ManagedByLabelValue))
			Expect(route.Spec.Hostnames).To(ContainElement(gatewayv1.Hostname("user.example.com")))
		})
	})

	Context("When creating a PocketIDInstance with StatefulSet type", func() {
		const instanceName = "test-statefulset-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			// Create secret for encryption key
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// Create the Instance with StatefulSet type
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "StatefulSet",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create a StatefulSet instead of Deployment", func() {
			// Verify StatefulSet is created
			sts := &appsv1.StatefulSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, sts)
			}, timeout, interval).Should(Succeed())

			Expect(sts.Spec.Template.Spec.Containers).To(HaveLen(1))
			Expect(sts.Spec.Template.Spec.Containers[0].Name).To(Equal("pocket-id"))

			// Verify Deployment is NOT created
			deployment := &appsv1.Deployment{}
			err := k8sClient.Get(ctx, types.NamespacedName{
				Name:      instanceName,
				Namespace: namespace,
			}, deployment)
			Expect(err).To(HaveOccurred())
		})
	})

	Context("When creating a PocketIDInstance with persistence enabled", func() {
		const instanceName = "test-persistence-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: true,
						Size:    resource.MustParse("2Gi"),
						Cache:   &pocketidinternalv1alpha1.CacheConfig{Enabled: true, Size: resource.MustParse("1Gi")},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create a PersistentVolumeClaim", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, timeout, interval).Should(Succeed())

			Expect(pvc.Spec.Resources.Requests[corev1.ResourceStorage]).To(Equal(instance.Spec.Persistence.Size))
			Expect(pvc.Spec.AccessModes).To(ContainElement(corev1.ReadWriteOnce))

			// Verify owner reference
			Expect(pvc.OwnerReferences).To(HaveLen(1))
			Expect(pvc.OwnerReferences[0].Name).To(Equal(instanceName))

			cachePVC := &corev1.PersistentVolumeClaim{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{Name: instanceName + "-cache", Namespace: namespace}, cachePVC)
			}, timeout, interval).Should(Succeed())
			Expect(cachePVC.Spec.Resources.Requests[corev1.ResourceStorage]).To(Equal(resource.MustParse("1Gi")))

			// Another tool labels the PVC, then a kubectl scale: the operator takes replicas back and keeps the label.
			base := pvc.DeepCopy()
			pvc.Labels["backup"] = "daily"
			Expect(k8sClient.Patch(ctx, pvc, client.MergeFrom(base))).To(Succeed())

			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, deployment)
			}, timeout, interval).Should(Succeed())
			replicas := *deployment.Spec.Replicas
			scale := &autoscalingv1.Scale{Spec: autoscalingv1.ScaleSpec{Replicas: replicas + 2}}
			Expect(k8sClient.SubResource("scale").Update(ctx, deployment, client.WithSubResourceBody(scale))).To(Succeed())

			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(deployment), deployment)).To(Succeed())
				g.Expect(*deployment.Spec.Replicas).To(Equal(replicas))
			}, timeout, interval).Should(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pvc), pvc)).To(Succeed())
			Expect(pvc.Labels).To(HaveKeyWithValue("backup", "daily"))
		})

		It("Should mount the PVC in the Deployment", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Check volume is defined
			volumes := deployment.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(3)) // + tmpfs
			Expect(volumes[0].Name).To(Equal("data"))
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim).NotTo(BeNil())
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim.ClaimName).To(Equal(instanceName + "-data"))
			Expect(volumes[1].Name).To(Equal("cache"))
			Expect(volumes[1].VolumeSource.PersistentVolumeClaim).NotTo(BeNil())
			Expect(volumes[1].VolumeSource.PersistentVolumeClaim.ClaimName).To(Equal(instanceName + "-cache"))

			// Check volume mount
			volumeMounts := deployment.Spec.Template.Spec.Containers[0].VolumeMounts
			Expect(volumeMounts).To(HaveLen(3)) // + tmpfs
			Expect(volumeMounts[0].Name).To(Equal("data"))
			Expect(volumeMounts[0].MountPath).To(Equal("/app/data"))
			Expect(volumeMounts[1].Name).To(Equal("cache"))
			Expect(volumeMounts[1].MountPath).To(Equal("/app/cache"))
		})
	})

	Context("When the cache uses the data PVC as its existingClaim", func() {
		const instanceName = "test-shared-claim-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: instanceName + "-secret", Namespace: namespace},
				Data:       map[string][]byte{"encryption-key": []byte("test-encryption-key-value")},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{Name: instanceName, Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{Name: secret.Name},
								Key:                  "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: true,
						Size:    resource.MustParse("2Gi"),
						Cache:   &pocketidinternalv1alpha1.CacheConfig{Enabled: true, ExistingClaim: instanceName + "-data", SubPath: "cache"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			_ = k8sClient.Delete(ctx, instance)
			_ = k8sClient.Delete(ctx, secret)
		})

		It("Should still create and manage the data PVC", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{Name: instanceName + "-data", Namespace: namespace}, pvc)
			}, timeout, interval).Should(Succeed())
			Expect(common.IsManagedByOperator(pvc)).To(BeTrue())
			Expect(pvc.OwnerReferences).To(HaveLen(1))
			Expect(pvc.OwnerReferences[0].Name).To(Equal(instanceName))
		})
	})

	Context("When creating a PocketIDInstance with persistence disabled", func() {
		const instanceName = "test-no-persistence-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: false,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should NOT create a PersistentVolumeClaim", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).ShouldNot(Succeed())
		})

		It("Should use an emptyDir volume", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			volumes := deployment.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(2)) // + tmpfs
			Expect(volumes[0].Name).To(Equal("data"))
			Expect(volumes[0].VolumeSource.EmptyDir).NotTo(BeNil())

			volumeMounts := deployment.Spec.Template.Spec.Containers[0].VolumeMounts
			Expect(volumeMounts).To(HaveLen(3)) // + tmp and cache on tmpfs
			Expect(volumeMounts[0].MountPath).To(Equal("/app/data"))
		})
	})

	Context("When creating a PocketIDInstance with existing PVC", func() {
		var instanceName string
		var existingPVCName string

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var existingPVC *corev1.PersistentVolumeClaim

		BeforeEach(func() {
			// Generate unique names to avoid conflicts
			instanceName = "test-existing-pvc-instance-" + utilrand.String(5)
			existingPVCName = "my-existing-pvc-" + utilrand.String(5)

			// Create an existing PVC
			existingPVC = &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      existingPVCName,
					Namespace: namespace,
				},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceStorage: resource.MustParse("5Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existingPVC)).To(Succeed())

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled:       true,
						Size:          resource.MustParse("1Gi"),
						ExistingClaim: existingPVC.Name,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if existingPVC != nil {
				_ = k8sClient.Delete(ctx, existingPVC)
			}
		})

		It("Should NOT create a new PVC", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).ShouldNot(Succeed())
		})

		It("Should mount the existing PVC", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			volumes := deployment.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(2)) // + tmpfs
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim).NotTo(BeNil())
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim.ClaimName).To(Equal(existingPVCName))
		})
	})

	Context("When creating a PocketIDInstance with existing PVC having the default name", func() {
		var instanceName string
		var existingPVCName string

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var existingPVC *corev1.PersistentVolumeClaim

		BeforeEach(func() {
			// Use the same name as what the operator would generate by default
			instanceName = "test-default-pvc-name-" + utilrand.String(5)
			existingPVCName = instanceName + "-data"

			// Create an existing PVC
			existingPVC = &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      existingPVCName,
					Namespace: namespace,
				},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceStorage: resource.MustParse("5Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existingPVC)).To(Succeed())

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled:       true,
						Size:          resource.MustParse("1Gi"),
						ExistingClaim: existingPVC.Name,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if existingPVC != nil {
				_ = k8sClient.Delete(ctx, existingPVC)
			}
		})

		It("Should NOT delete the existing PVC even though it has the default name", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      existingPVCName,
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).Should(Succeed())
		})
	})

	Context("When switching from default PVC to a different existing PVC", func() {
		var instanceName string
		var defaultPVCName string
		var existingPVCName string

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var existingPVC *corev1.PersistentVolumeClaim

		BeforeEach(func() {
			instanceName = "test-switch-pvc-" + utilrand.String(5)
			defaultPVCName = instanceName + "-data"
			existingPVCName = "other-pvc-" + utilrand.String(5)

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// 1. Create instance with default persistence
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: true,
						Size:    resource.MustParse("1Gi"),
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())

			// Wait for default PVC to be created
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      defaultPVCName,
					Namespace: namespace,
				}, pvc)
			}, timeout, interval).Should(Succeed())

			// 2. Create a different PVC
			existingPVC = &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      existingPVCName,
					Namespace: namespace,
				},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceStorage: resource.MustParse("1Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existingPVC)).To(Succeed())

			// 3. Update instance to use existingClaim
			base := instance.DeepCopy()
			instance.Spec.Persistence.ExistingClaim = existingPVCName
			Expect(k8sClient.Patch(ctx, instance, client.MergeFrom(base))).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if existingPVC != nil {
				_ = k8sClient.Delete(ctx, existingPVC)
			}
		})

		It("Should delete the old default PVC", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      defaultPVCName,
					Namespace: namespace,
				}, pvc)
				if err != nil {
					return apierrors.IsNotFound(err)
				}
				return !pvc.DeletionTimestamp.IsZero()
			}, timeout, interval).Should(BeTrue(), "Default PVC should be deleted or marked for deletion when switching to a different existingClaim")
		})
	})

	Context("When adopting a default PVC as an existing claim", func() {
		var instanceName string
		var defaultPVCName string

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			instanceName = "test-adopt-pvc-" + utilrand.String(5)
			defaultPVCName = instanceName + "-data"

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// 1. Create instance with default persistence
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: true,
						Size:    resource.MustParse("1Gi"),
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())

			// Wait for default PVC to be created with ownerRef
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() int {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      defaultPVCName,
					Namespace: namespace,
				}, pvc)
				if err != nil {
					return 0
				}
				return len(pvc.OwnerReferences)
			}, timeout, interval).Should(BeNumerically(">", 0))

			// 2. Update instance to use same PVC as existingClaim
			base := instance.DeepCopy()
			instance.Spec.Persistence.ExistingClaim = defaultPVCName
			Expect(k8sClient.Patch(ctx, instance, client.MergeFrom(base))).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			pvc := &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					Name:      defaultPVCName,
					Namespace: namespace,
				},
			}
			_ = k8sClient.Delete(ctx, pvc)
		})

		It("Should remove ownerReference and managed-by labels from the PVC", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      defaultPVCName,
					Namespace: namespace,
				}, pvc)
				if err != nil {
					return false
				}
				// Check if ownerReferences are gone and managed-by label is gone
				return len(pvc.OwnerReferences) == 0 && pvc.Labels["managed-by"] != "pocket-id-operator"
			}, timeout, interval).Should(BeTrue(), "OwnerReferences and managed-by labels should be removed")
		})
	})

	Context("When creating a StatefulSet with persistence enabled", func() {
		const instanceName = "test-sts-persistence-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "StatefulSet",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled:     true,
						Size:        resource.MustParse("3Gi"),
						AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
						Cache:       &pocketidinternalv1alpha1.CacheConfig{Enabled: true, Size: resource.MustParse("1Gi")},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create a StatefulSet with volumeClaimTemplates", func() {
			sts := &appsv1.StatefulSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, sts)
			}, timeout, interval).Should(Succeed())

			// Verify volumeClaimTemplates is configured
			Expect(sts.Spec.VolumeClaimTemplates).To(HaveLen(2))
			Expect(sts.Spec.VolumeClaimTemplates[0].Name).To(Equal("data"))
			Expect(sts.Spec.VolumeClaimTemplates[0].Spec.AccessModes).To(Equal([]corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}))
			Expect(sts.Spec.VolumeClaimTemplates[0].Spec.Resources.Requests[corev1.ResourceStorage]).To(Equal(resource.MustParse("3Gi")))
			Expect(sts.Spec.VolumeClaimTemplates[1].Name).To(Equal("cache"))
			Expect(sts.Spec.VolumeClaimTemplates[1].Spec.Resources.Requests[corev1.ResourceStorage]).To(Equal(resource.MustParse("1Gi")))

			// Verify volume mount is configured
			volumeMounts := sts.Spec.Template.Spec.Containers[0].VolumeMounts
			Expect(volumeMounts).To(HaveLen(3)) // + tmpfs
			Expect(volumeMounts[0].Name).To(Equal("data"))
			Expect(volumeMounts[0].MountPath).To(Equal("/app/data"))
			Expect(volumeMounts[1].Name).To(Equal("cache"))
			Expect(volumeMounts[1].MountPath).To(Equal("/app/cache"))

			// Verify no data volume in pod template (because volumeClaimTemplates handles it); only tmpfs remains
			volumes := sts.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(1))
			Expect(volumes[0].Name).To(Equal("tmpfs"))
		})

		It("Should reject changes to persistence.cache", func() {
			Eventually(func() error {
				latest := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, latest); err != nil {
					return err
				}
				latest.Spec.Persistence.Cache.Size = resource.MustParse("2Gi")
				return k8sClient.Update(ctx, latest)
			}, timeout, interval).Should(MatchError(ContainSubstring("persistence.cache is immutable when deploymentType is StatefulSet")))
		})

		It("Should reject changes to the data volumeClaimTemplate but not to its mount", func() {
			update := func(mutate func(*pocketidinternalv1alpha1.PocketIDInstance)) func() error {
				return func() error {
					latest := &pocketidinternalv1alpha1.PocketIDInstance{}
					if err := k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, latest); err != nil {
						return err
					}
					mutate(latest)
					return k8sClient.Update(ctx, latest)
				}
			}
			Eventually(update(func(i *pocketidinternalv1alpha1.PocketIDInstance) {
				i.Spec.Persistence.Size = resource.MustParse("4Gi")
			}), timeout, interval).Should(MatchError(ContainSubstring("volumeClaimTemplate")))
			Eventually(update(func(i *pocketidinternalv1alpha1.PocketIDInstance) {
				i.Spec.Persistence.Path = "/data"
			}), timeout, interval).Should(Succeed())
		})

		It("Should keep the volumeClaimTemplate labels when spec.labels change", func() {
			sts := &appsv1.StatefulSet{}
			key := types.NamespacedName{Name: instanceName, Namespace: namespace}
			Eventually(func() error { return k8sClient.Get(ctx, key, sts) }, timeout, interval).Should(Succeed())
			claimLabels := sts.Spec.VolumeClaimTemplates[0].Labels

			Eventually(func() error {
				latest := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, key, latest); err != nil {
					return err
				}
				latest.Spec.Labels = map[string]string{"team": "identity"}
				return k8sClient.Update(ctx, latest)
			}, timeout, interval).Should(Succeed())

			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Get(ctx, key, sts)).To(Succeed())
				g.Expect(sts.Labels).To(HaveKeyWithValue("team", "identity"))
				g.Expect(sts.Spec.VolumeClaimTemplates[0].Labels).To(Equal(claimLabels))
			}, timeout, interval).Should(Succeed())
		})

		It("Should NOT create a separate PersistentVolumeClaim", func() {
			// StatefulSets manage their own PVCs via volumeClaimTemplates
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).ShouldNot(Succeed())
		})
	})

	Context("When creating a StatefulSet with an existing PVC", func() {
		const instanceName = "test-sts-existing-claim"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var existingPVC *corev1.PersistentVolumeClaim

		BeforeEach(func() {
			existingPVC = &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{
					GenerateName: "existing-sts-pvc-",
					Namespace:    namespace,
				},
				Spec: corev1.PersistentVolumeClaimSpec{
					AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					Resources: corev1.VolumeResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceStorage: resource.MustParse("2Gi"),
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existingPVC)).To(Succeed())

			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "StatefulSet",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled:       true,
						Size:          resource.MustParse("1Gi"),
						ExistingClaim: existingPVC.Name,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if existingPVC != nil {
				_ = k8sClient.Delete(ctx, existingPVC)
			}
		})

		It("Should mount the existing PVC and not create templates", func() {
			sts := &appsv1.StatefulSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, sts)
			}, timeout, interval).Should(Succeed())

			Expect(sts.Spec.VolumeClaimTemplates).To(BeEmpty())

			volumes := sts.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(2)) // + tmpfs
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim).NotTo(BeNil())
			Expect(volumes[0].VolumeSource.PersistentVolumeClaim.ClaimName).To(Equal(existingPVC.Name))
		})

		It("Should NOT create a separate PersistentVolumeClaim", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).ShouldNot(Succeed())
		})

		It("Should allow persistence changes while there is no data volumeClaimTemplate", func() {
			Eventually(func() error {
				latest := &pocketidinternalv1alpha1.PocketIDInstance{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: instanceName, Namespace: namespace}, latest); err != nil {
					return err
				}
				latest.Spec.Persistence.Size = resource.MustParse("2Gi")
				return k8sClient.Update(ctx, latest)
			}, timeout, interval).Should(Succeed())
		})
	})

	Context("When creating a StatefulSet with persistence disabled", func() {
		const instanceName = "test-sts-no-persistence-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					DeploymentType: "StatefulSet",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: false,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should use an emptyDir volume in StatefulSet", func() {
			sts := &appsv1.StatefulSet{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, sts)
			}, timeout, interval).Should(Succeed())

			// Verify emptyDir volume is configured
			volumes := sts.Spec.Template.Spec.Volumes
			Expect(volumes).To(HaveLen(2)) // + tmpfs
			Expect(volumes[0].Name).To(Equal("data"))
			Expect(volumes[0].VolumeSource.EmptyDir).NotTo(BeNil())

			// Verify volume mount
			volumeMounts := sts.Spec.Template.Spec.Containers[0].VolumeMounts
			Expect(volumeMounts).To(HaveLen(3)) // + tmp and cache on tmpfs
			Expect(volumeMounts[0].Name).To(Equal("data"))
			Expect(volumeMounts[0].MountPath).To(Equal("/app/data"))

			// Verify NO volumeClaimTemplates
			Expect(sts.Spec.VolumeClaimTemplates).To(BeEmpty())
		})

		It("Should NOT create any PersistentVolumeClaim", func() {
			pvc := &corev1.PersistentVolumeClaim{}
			Consistently(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, time.Second*2, interval).ShouldNot(Succeed())
		})
	})

	Context("When using plaintext environment variables", func() {
		const instanceName = "test-plaintext-env"

		var instance *pocketidinternalv1alpha1.PocketIDInstance

		BeforeEach(func() {
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						Value: "my-plaintext-encryption-key",
					},
					DatabaseUrl: &pocketidinternalv1alpha1.SensitiveValue{
						Value: "/app/data",
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
		})

		It("Should create a Deployment with plaintext environment variables", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			envVars := deployment.Spec.Template.Spec.Containers[0].Env

			// Check ENCRYPTION_KEY is set as plaintext
			var encKeyEnv *corev1.EnvVar
			var dbUrlEnv *corev1.EnvVar
			for i := range envVars {
				if envVars[i].Name == envEncryptionKey {
					encKeyEnv = &envVars[i]
				}
				if envVars[i].Name == envDBConnectionString {
					dbUrlEnv = &envVars[i]
				}
			}

			Expect(encKeyEnv).NotTo(BeNil())
			Expect(encKeyEnv.Value).To(Equal("my-plaintext-encryption-key"))
			Expect(encKeyEnv.ValueFrom).To(BeNil())

			Expect(dbUrlEnv).NotTo(BeNil())
			Expect(dbUrlEnv.Value).To(Equal("/app/data"))
			Expect(dbUrlEnv.ValueFrom).To(BeNil())
		})
	})

	Context("When mixing plaintext and secret references", func() {
		const instanceName = "test-mixed-env"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"db-password": []byte("super-secret-password"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						Value: "plaintext-key-with-16-chars",
					},
					DatabaseUrl: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "db-password",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should handle mixed plaintext and secret references", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			envVars := deployment.Spec.Template.Spec.Containers[0].Env

			var encKeyEnv *corev1.EnvVar
			var dbUrlEnv *corev1.EnvVar
			for i := range envVars {
				if envVars[i].Name == envEncryptionKey {
					encKeyEnv = &envVars[i]
				}
				if envVars[i].Name == envDBConnectionString {
					dbUrlEnv = &envVars[i]
				}
			}

			// EncryptionKey should be plaintext
			Expect(encKeyEnv).NotTo(BeNil())
			Expect(encKeyEnv.Value).To(Equal("plaintext-key-with-16-chars"))
			Expect(encKeyEnv.ValueFrom).To(BeNil())

			// DatabaseUrl should be from secret
			Expect(dbUrlEnv).NotTo(BeNil())
			Expect(dbUrlEnv.ValueFrom).NotTo(BeNil())
			Expect(dbUrlEnv.ValueFrom.SecretKeyRef).NotTo(BeNil())
			Expect(dbUrlEnv.ValueFrom.SecretKeyRef.Name).To(Equal(secret.Name))
			Expect(dbUrlEnv.ValueFrom.SecretKeyRef.Key).To(Equal("db-password"))
			Expect(dbUrlEnv.Value).To(BeEmpty())
		})
	})

	It("validates asset sources against the instance mode and UI configuration", func() {
		assets := &pocketidinternalv1alpha1.UIAssets{}
		instance := &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "external-assets", Namespace: namespace},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
				External: &pocketidinternalv1alpha1.ExternalInstanceConfig{
					URL:             "https://auth.example.org",
					APIKeySecretRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "api"}, Key: "key"},
				},
			},
		}
		validate := func() error { return k8sClient.Create(ctx, instance.DeepCopy(), client.DryRunAll) }
		Expect(validate()).To(Succeed())
		instance.Spec.UI = &pocketidinternalv1alpha1.UIConfig{Assets: assets}
		assets.LogoLight = &pocketidinternalv1alpha1.UIImage{URL: "https://cdn.example.org/light.svg"}
		Expect(validate()).To(Succeed())
		assets.LogoDark = &pocketidinternalv1alpha1.UIImage{FilePath: "/dark.svg"}
		Expect(validate()).To(MatchError(ContainSubstring("ui.assets filePath requires a managed instance")))
		assets.LogoDark = nil
		assets.SquareLogo = &pocketidinternalv1alpha1.UIImage{FilePath: "/square.png"}
		Expect(validate()).To(MatchError(ContainSubstring("ui.assets filePath requires a managed instance")))
		assets.SquareLogo = nil
		assets.Font = &pocketidinternalv1alpha1.UIFont{FilePath: "/title.woff2"}
		Expect(validate()).To(MatchError(ContainSubstring("ui.assets filePath requires a managed instance")))
		instance.Spec.External = nil
		instance.Spec.EncryptionKey = &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key-value"}
		Expect(validate()).To(Succeed())
		instance.Spec.UIConfigDisabled = new(true)
		Expect(validate()).To(MatchError(ContainSubstring("ui.assets URLs require uiConfigDisabled to be false or unset")))
		assets.LogoLight = &pocketidinternalv1alpha1.UIImage{FilePath: "/light.svg"}
		Expect(validate()).To(Succeed())
		assets.SquareLogo = &pocketidinternalv1alpha1.UIImage{URL: "https://cdn.example.org/square.png"}
		Expect(validate()).To(MatchError(ContainSubstring("ui.assets URLs require uiConfigDisabled to be false or unset")))
	})

	It("requires exactly one source for each UI image", func() {
		image := &pocketidinternalv1alpha1.UIImage{URL: "https://cdn.example.org/logo.svg", FilePath: "/logo.svg"}
		instance := &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "invalid-assets", Namespace: namespace},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
				EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key-value"},
				UI:            &pocketidinternalv1alpha1.UIConfig{Assets: &pocketidinternalv1alpha1.UIAssets{LogoLight: image}},
			},
		}
		Expect(k8sClient.Create(ctx, instance)).To(MatchError(ContainSubstring("set exactly one of url or filePath")))
		*image = pocketidinternalv1alpha1.UIImage{}
		Expect(k8sClient.Create(ctx, instance)).To(MatchError(ContainSubstring("set exactly one of url or filePath")))
	})

	Context("When creating a PocketIDInstance with encryption key shorter than 16 bytes", func() {
		const instanceName = "test-short-key"

		It("Should reject the PocketIDInstance with validation error", func() {
			instance := &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						Value: "short-key",
					},
				},
			}

			err := k8sClient.Create(ctx, instance)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("encryptionKey value must be at least 16 characters"))
		})
	})

	DescribeTable("Should validate previousAppUrl", func(url string, valid bool) {
		err := k8sClient.Create(ctx, &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "previous-app-url", Namespace: namespace},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
				EncryptionKey:  &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key"},
				PreviousAppURL: url,
			},
		}, client.DryRunAll)
		if valid {
			Expect(err).NotTo(HaveOccurred())
		} else {
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "got %v", err)
		}
	},
		Entry("HTTPS", "https://old.example.com", true),
		Entry("trailing slash", "https://old.example.com/", true),
		Entry("HTTP", "http://old.example.com", false),
		Entry("port", "https://old.example.com:8443", false),
		Entry("path", "https://old.example.com/login", false),
	)

	Context("When updating a PocketIDInstance", func() {
		const instanceName = "test-update-instance"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					Image: "ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21",
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())

			// Wait for initial deployment
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should update Deployment when image changes", func() {
			// Update the instance image
			Eventually(func() error {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance); err != nil {
					return err
				}
				instance.Spec.Image = "ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21"
				return k8sClient.Update(ctx, instance)
			}, timeout, interval).Should(Succeed())

			// Verify deployment is updated
			deployment := &appsv1.Deployment{}
			Eventually(func() string {
				if err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment); err != nil {
					return ""
				}
				return deployment.Spec.Template.Spec.Containers[0].Image
			}, timeout, interval).Should(Equal("ghcr.io/pocket-id/pocket-id:v3.6.0@sha256:ac9641f9d6edf9f98f02aa946706206fea63ffe18e8d7c05fe142c8f03b9de21"))
		})

		It("Should stop every pod before HA_ENABLED changes", func() {
			oldPod := func() *corev1.Pod {
				return &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Name: instanceName + "-old", Namespace: namespace, Labels: map[string]string{
						"app.kubernetes.io/name": "pocket-id", "app.kubernetes.io/instance": instanceName,
					}},
					Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "pocket-id", Image: "pocket-id"}}},
				}
			}
			update := func(replicas int32, strategy string) {
				Eventually(func() error {
					if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance); err != nil {
						return err
					}
					instance.Spec.Replicas, instance.Spec.UpdateStrategy = &replicas, strategy
					return k8sClient.Update(ctx, instance)
				}, timeout, interval).Should(Succeed())
			}
			deployment := &appsv1.Deployment{}
			workload := func() string {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), deployment); err != nil {
					return err.Error()
				}
				return fmt.Sprintf("%d %s", *deployment.Spec.Replicas, deployment.Spec.Strategy.Type)
			}

			By("scaling a single pod to 3 replicas")
			Expect(k8sClient.Create(ctx, oldPod())).To(Succeed())
			update(3, "")
			Eventually(workload, timeout, interval).Should(Equal("0 RollingUpdate"))
			Consistently(workload, "1s", interval).Should(Equal("0 RollingUpdate"))
			By("ignoring an old pod that was evicted")
			evicted := oldPod()
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(evicted), evicted)).To(Succeed())
			evicted.Status.Phase = corev1.PodFailed
			Expect(k8sClient.Status().Update(ctx, evicted)).To(Succeed())
			Eventually(workload, timeout, interval).Should(Equal("3 RollingUpdate"))
			Expect(k8sClient.Delete(ctx, evicted)).To(Succeed())

			By("scaling down to 1 replica that keeps rolling")
			Expect(k8sClient.Create(ctx, oldPod())).To(Succeed())
			update(1, "RollingUpdate")
			Eventually(workload, timeout, interval).Should(Equal("1 RollingUpdate"))

			By("going back to the default Recreate")
			update(1, "")
			Eventually(workload, timeout, interval).Should(Equal("0 Recreate"))
			Expect(k8sClient.Delete(ctx, oldPod())).To(Succeed())
			Eventually(workload, timeout, interval).Should(Equal("1 Recreate"))
		})

		It("Should reject changes to deploymentType", func() {
			// Attempt to change deploymentType from Deployment to StatefulSet
			Eventually(func() error {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance); err != nil {
					return err
				}
				instance.Spec.DeploymentType = "StatefulSet"
				return k8sClient.Update(ctx, instance)
			}, timeout, interval).ShouldNot(Succeed())
		})
	})

	Context("When disabling persistence after it was enabled", func() {
		const instanceName = "test-disable-persistence"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled:     true,
						Size:        resource.MustParse("1Gi"),
						AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())

			// Wait for PVC to be created
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
			}, timeout, interval).Should(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should delete the PVC when persistence is disabled", func() {
			// Disable persistence
			Eventually(func() error {
				if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance); err != nil {
					return err
				}
				instance.Spec.Persistence.Enabled = false
				return k8sClient.Update(ctx, instance)
			}, timeout, interval).Should(Succeed())

			// Verify PVC is marked for deletion (has deletion timestamp)
			pvc := &corev1.PersistentVolumeClaim{}
			Eventually(func() bool {
				err := k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-data",
					Namespace: namespace,
				}, pvc)
				if err != nil {
					// PVC is gone
					return true
				}
				// PVC has deletion timestamp
				return !pvc.DeletionTimestamp.IsZero()
			}, timeout, interval).Should(BeTrue())
		})
	})

	Context("When creating a PocketIDInstance with default security contexts", func() {
		const instanceName = "test-security-defaults"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should apply secure default security contexts", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Verify pod security context defaults
			podSecCtx := deployment.Spec.Template.Spec.SecurityContext
			Expect(podSecCtx).NotTo(BeNil())
			Expect(podSecCtx.RunAsNonRoot).NotTo(BeNil())
			Expect(*podSecCtx.RunAsNonRoot).To(BeTrue())
			Expect(podSecCtx.RunAsUser).NotTo(BeNil())
			Expect(*podSecCtx.RunAsUser).To(Equal(int64(65534)))
			Expect(podSecCtx.RunAsGroup).NotTo(BeNil())
			Expect(*podSecCtx.RunAsGroup).To(Equal(int64(65534)))
			Expect(podSecCtx.FSGroup).NotTo(BeNil())
			Expect(*podSecCtx.FSGroup).To(Equal(int64(65534)))
			Expect(podSecCtx.SeccompProfile).NotTo(BeNil())
			Expect(podSecCtx.SeccompProfile.Type).To(Equal(corev1.SeccompProfileTypeRuntimeDefault))

			// Verify container security context defaults
			containerSecCtx := deployment.Spec.Template.Spec.Containers[0].SecurityContext
			Expect(containerSecCtx).NotTo(BeNil())
			Expect(containerSecCtx.AllowPrivilegeEscalation).NotTo(BeNil())
			Expect(*containerSecCtx.AllowPrivilegeEscalation).To(BeFalse())
			Expect(containerSecCtx.RunAsNonRoot).NotTo(BeNil())
			Expect(*containerSecCtx.RunAsNonRoot).To(BeTrue())
			Expect(containerSecCtx.ReadOnlyRootFilesystem).NotTo(BeNil())
			Expect(*containerSecCtx.ReadOnlyRootFilesystem).To(BeTrue())
			Expect(containerSecCtx.Capabilities).NotTo(BeNil())
			Expect(containerSecCtx.Capabilities.Drop).To(ContainElement(corev1.Capability("ALL")))
		})
	})

	Context("When creating a PocketIDInstance with custom security contexts", func() {
		const instanceName = "test-security-custom"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			customRunAsUser := int64(1000)
			customFSGroup := int64(2000)
			readOnlyRootFS := true

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					PodSecurityContext: &corev1.PodSecurityContext{
						FSGroup: &customFSGroup,
					},
					ContainerSecurityContext: &corev1.SecurityContext{
						RunAsUser:              &customRunAsUser,
						ReadOnlyRootFilesystem: &readOnlyRootFS,
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should merge custom values with defaults", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Verify pod security context - custom FSGroup, default RunAsUser
			podSecCtx := deployment.Spec.Template.Spec.SecurityContext
			Expect(podSecCtx).NotTo(BeNil())
			Expect(*podSecCtx.FSGroup).To(Equal(int64(2000)))    // Custom value
			Expect(*podSecCtx.RunAsUser).To(Equal(int64(65534))) // Default value
			Expect(*podSecCtx.RunAsNonRoot).To(BeTrue())         // Default value

			// Verify container security context - custom RunAsUser and ReadOnlyRootFilesystem, default AllowPrivilegeEscalation
			containerSecCtx := deployment.Spec.Template.Spec.Containers[0].SecurityContext
			Expect(containerSecCtx).NotTo(BeNil())
			Expect(*containerSecCtx.RunAsUser).To(Equal(int64(1000)))                              // Custom value
			Expect(*containerSecCtx.ReadOnlyRootFilesystem).To(BeTrue())                           // Custom value
			Expect(*containerSecCtx.AllowPrivilegeEscalation).To(BeFalse())                        // Default value
			Expect(containerSecCtx.Capabilities.Drop).To(ContainElement(corev1.Capability("ALL"))) // Default value
		})
	})

	Context("When creating a PocketIDInstance with custom labels and annotations", func() {
		const instanceName = "test-labels-annotations"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Labels: map[string]string{
						"custom-label":  "custom-value",
						"another-label": "another-value",
						"team":          "platform",
					},
					Annotations: map[string]string{
						"custom-annotation":    "custom-annotation-value",
						"prometheus.io/scrape": "true",
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should apply labels and annotations to Deployment and pod template", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Verify labels on Deployment
			Expect(deployment.Labels).To(HaveKeyWithValue("custom-label", "custom-value"))
			Expect(deployment.Labels).To(HaveKeyWithValue("another-label", "another-value"))
			Expect(deployment.Labels).To(HaveKeyWithValue("team", "platform"))

			// Verify annotations on Deployment
			Expect(deployment.Annotations).To(HaveKeyWithValue("custom-annotation", "custom-annotation-value"))
			Expect(deployment.Annotations).To(HaveKeyWithValue("prometheus.io/scrape", "true"))

			// Verify labels on pod template (should include both default and custom)
			podLabels := deployment.Spec.Template.Labels
			Expect(podLabels).To(HaveKeyWithValue("app.kubernetes.io/name", "pocket-id"))
			Expect(podLabels).To(HaveKeyWithValue("app.kubernetes.io/instance", instanceName))
			Expect(podLabels).To(HaveKeyWithValue("custom-label", "custom-value"))
			Expect(podLabels).To(HaveKeyWithValue("team", "platform"))

			// Verify annotations on pod template
			podAnnotations := deployment.Spec.Template.Annotations
			Expect(podAnnotations).To(HaveKeyWithValue("custom-annotation", "custom-annotation-value"))
			Expect(podAnnotations).To(HaveKeyWithValue("prometheus.io/scrape", "true"))
		})
	})

	Context("When creating a PocketIDInstance with explicit auth config", func() {
		const instanceName = "test-auth-explicit"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					AppURL: "https://auth.example.com",
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create the instance with explicit auth config", func() {
			createdInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, createdInstance)
			}, timeout, interval).Should(Succeed())
		})
	})

	Context("When creating a PocketIDInstance without auth config (defaults)", func() {
		const instanceName = "test-auth-default"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// Create instance WITHOUT auth config - should use defaults
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					AppURL: "https://auth.example.com",
					// Auth is intentionally nil - controller should use defaults
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create the instance without auth config (controller uses defaults)", func() {
			createdInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, createdInstance)
			}, timeout, interval).Should(Succeed())
		})
	})

	Context("When creating a PocketIDInstance with auth using default values", func() {
		const instanceName = "test-auth-with-defaults"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			// Create with explicit auth using kubebuilder defaults
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					AppURL: "https://auth.example.com",
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
		})

		It("Should create the instance with default auth values", func() {
			createdInstance := &pocketidinternalv1alpha1.PocketIDInstance{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, createdInstance)
			}, timeout, interval).Should(Succeed())
		})
	})

	Context("Static API Key Secret Lifecycle", func() {
		Context("When creating a PocketIDInstance", func() {
			const instanceName = "test-static-api-key-creation"

			var instance *pocketidinternalv1alpha1.PocketIDInstance
			var secret *corev1.Secret

			BeforeEach(func() {
				secret = &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName + "-secret",
						Namespace: namespace,
					},
					Data: map[string][]byte{
						"encryption-key": []byte("test-encryption-key-value"),
					},
				}
				Expect(k8sClient.Create(ctx, secret)).To(Succeed())

				instance = &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName,
						Namespace: namespace,
					},
					Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
						EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: secret.Name,
									},
									Key: "encryption-key",
								},
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, instance)).To(Succeed())
			})

			AfterEach(func() {
				if instance != nil {
					_ = k8sClient.Delete(ctx, instance)
				}
				if secret != nil {
					_ = k8sClient.Delete(ctx, secret)
				}
			})

			It("Should automatically create a static API key secret", func() {
				staticSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, staticSecret)
				}, timeout, interval).Should(Succeed())

				// Verify secret has a token field
				Expect(staticSecret.Data).To(HaveKey("token"))
				token := string(staticSecret.Data["token"])
				Expect(token).NotTo(BeEmpty())

				// Verify token is a valid base64-encoded string
				_, err := base64.URLEncoding.DecodeString(token)
				Expect(err).NotTo(HaveOccurred())
			})

			// Consumers read the secret's name from status rather than reconstructing the
			// naming convention, so the field has to be populated, not merely derivable.
			It("Should record the static API key secret name in status", func() {
				Eventually(func(g Gomega) {
					instance := &pocketidinternalv1alpha1.PocketIDInstance{}
					g.Expect(k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, instance)).To(Succeed())
					g.Expect(instance.Status.StaticAPIKeySecretName).To(Equal(instanceName + "-static-api-key"))
				}, timeout, interval).Should(Succeed())
			})

			It("Should set controller reference on the static API key secret", func() {
				staticSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, staticSecret)
				}, timeout, interval).Should(Succeed())

				// Verify owner reference is set
				Expect(staticSecret.OwnerReferences).To(HaveLen(1))
				Expect(staticSecret.OwnerReferences[0].Name).To(Equal(instanceName))
				Expect(staticSecret.OwnerReferences[0].Kind).To(Equal("PocketIDInstance"))
				Expect(*staticSecret.OwnerReferences[0].Controller).To(BeTrue())
			})

			It("Should inject STATIC_API_KEY env var referencing the secret", func() {
				deployment := &appsv1.Deployment{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, deployment)
				}, timeout, interval).Should(Succeed())

				envVars := deployment.Spec.Template.Spec.Containers[0].Env

				var staticAPIKeyEnv *corev1.EnvVar
				for i := range envVars {
					if envVars[i].Name == "STATIC_API_KEY" {
						staticAPIKeyEnv = &envVars[i]
						break
					}
				}

				Expect(staticAPIKeyEnv).NotTo(BeNil())
				Expect(staticAPIKeyEnv.ValueFrom).NotTo(BeNil())
				Expect(staticAPIKeyEnv.ValueFrom.SecretKeyRef).NotTo(BeNil())
				Expect(staticAPIKeyEnv.ValueFrom.SecretKeyRef.Name).To(Equal(instanceName + "-static-api-key"))
				Expect(staticAPIKeyEnv.ValueFrom.SecretKeyRef.Key).To(Equal("token"))
			})
		})

		Context("When deleting a PocketIDInstance", func() {
			const instanceName = "test-static-api-key-deletion"

			var instance *pocketidinternalv1alpha1.PocketIDInstance
			var secret *corev1.Secret

			It("Should have owner reference set for garbage collection", func() {
				secret = &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName + "-secret",
						Namespace: namespace,
					},
					Data: map[string][]byte{
						"encryption-key": []byte("test-encryption-key-value"),
					},
				}
				Expect(k8sClient.Create(ctx, secret)).To(Succeed())

				instance = &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName,
						Namespace: namespace,
					},
					Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
						EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: secret.Name,
									},
									Key: "encryption-key",
								},
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, instance)).To(Succeed())

				// Wait for static API key secret to be created
				staticSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, staticSecret)
				}, timeout, interval).Should(Succeed())

				// Verify owner reference ensures deletion with instance
				Expect(staticSecret.OwnerReferences).To(HaveLen(1))
				Expect(staticSecret.OwnerReferences[0].Name).To(Equal(instanceName))
				Expect(*staticSecret.OwnerReferences[0].Controller).To(BeTrue())
				Expect(*staticSecret.OwnerReferences[0].BlockOwnerDeletion).To(BeTrue())

				// Clean up
				_ = k8sClient.Delete(ctx, instance)
				_ = k8sClient.Delete(ctx, secret)
			})
		})

		Context("When static API key secret is deleted externally", func() {
			const instanceName = "test-static-api-key-regeneration"

			var instance *pocketidinternalv1alpha1.PocketIDInstance
			var secret *corev1.Secret

			BeforeEach(func() {
				secret = &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName + "-secret",
						Namespace: namespace,
					},
					Data: map[string][]byte{
						"encryption-key": []byte("test-encryption-key-value"),
					},
				}
				Expect(k8sClient.Create(ctx, secret)).To(Succeed())

				instance = &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName,
						Namespace: namespace,
					},
					Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
						EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: secret.Name,
									},
									Key: "encryption-key",
								},
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, instance)).To(Succeed())

				// Wait for static API key secret to be created
				staticSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, staticSecret)
				}, timeout, interval).Should(Succeed())
			})

			AfterEach(func() {
				if instance != nil {
					_ = k8sClient.Delete(ctx, instance)
				}
				if secret != nil {
					_ = k8sClient.Delete(ctx, secret)
				}
			})

			It("Should regenerate the static API key secret if deleted", func() {
				// Get the original secret token
				staticSecret := &corev1.Secret{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-static-api-key",
					Namespace: namespace,
				}, staticSecret)).To(Succeed())

				originalToken := string(staticSecret.Data["token"])
				Expect(originalToken).NotTo(BeEmpty())

				// Delete the static API key secret
				Expect(k8sClient.Delete(ctx, staticSecret)).To(Succeed())

				// Verify secret is recreated by controller
				newSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, newSecret)
				}, timeout, interval).Should(Succeed())

				// Verify the new secret has a token
				Expect(newSecret.Data).To(HaveKey("token"))
				newToken := string(newSecret.Data["token"])
				Expect(newToken).NotTo(BeEmpty())

				// Verify it's a different token (regenerated)
				Expect(newToken).NotTo(Equal(originalToken))

				// Verify owner reference is still set
				Expect(newSecret.OwnerReferences).To(HaveLen(1))
				Expect(newSecret.OwnerReferences[0].Name).To(Equal(instanceName))
			})

			It("Should maintain the same secret name after regeneration", func() {
				// Delete the static API key secret
				staticSecret := &corev1.Secret{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-static-api-key",
					Namespace: namespace,
				}, staticSecret)).To(Succeed())

				Expect(k8sClient.Delete(ctx, staticSecret)).To(Succeed())

				// Verify secret is recreated with the same name
				newSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, newSecret)
				}, timeout, interval).Should(Succeed())

				Expect(newSecret.Name).To(Equal(instanceName + "-static-api-key"))
			})
		})

		Context("When multiple reconciliations occur concurrently", func() {
			const instanceName = "test-static-api-key-concurrent"

			var instance *pocketidinternalv1alpha1.PocketIDInstance
			var secret *corev1.Secret

			BeforeEach(func() {
				secret = &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName + "-secret",
						Namespace: namespace,
					},
					Data: map[string][]byte{
						"encryption-key": []byte("test-encryption-key-value"),
					},
				}
				Expect(k8sClient.Create(ctx, secret)).To(Succeed())

				instance = &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName,
						Namespace: namespace,
					},
					Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
						EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: secret.Name,
									},
									Key: "encryption-key",
								},
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, instance)).To(Succeed())
			})

			AfterEach(func() {
				if instance != nil {
					_ = k8sClient.Delete(ctx, instance)
				}
				if secret != nil {
					_ = k8sClient.Delete(ctx, secret)
				}
			})

			It("Should only create one static API key secret", func() {
				// Wait for secret to be created
				staticSecret := &corev1.Secret{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName + "-static-api-key",
						Namespace: namespace,
					}, staticSecret)
				}, timeout, interval).Should(Succeed())

				// Get the token
				originalToken := string(staticSecret.Data["token"])
				Expect(originalToken).NotTo(BeEmpty())

				// Trigger another reconciliation by updating the instance
				Eventually(func() error {
					if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance); err != nil {
						return err
					}
					if instance.Annotations == nil {
						instance.Annotations = make(map[string]string)
					}
					instance.Annotations["test"] = "trigger-reconcile"
					return k8sClient.Update(ctx, instance)
				}, timeout, interval).Should(Succeed())

				// Wait a bit for reconciliation
				time.Sleep(time.Second)

				// Verify the token hasn't changed (same secret reused)
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-static-api-key",
					Namespace: namespace,
				}, staticSecret)).To(Succeed())

				currentToken := string(staticSecret.Data["token"])
				Expect(currentToken).To(Equal(originalToken))
			})
		})

		Context("When static API key secret changes", func() {
			const instanceName = "test-static-api-key-hash-rollout"

			var instance *pocketidinternalv1alpha1.PocketIDInstance
			var secret *corev1.Secret

			BeforeEach(func() {
				secret = &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName + "-secret",
						Namespace: namespace,
					},
					Data: map[string][]byte{
						"encryption-key": []byte("test-encryption-key-value"),
					},
				}
				Expect(k8sClient.Create(ctx, secret)).To(Succeed())

				instance = &pocketidinternalv1alpha1.PocketIDInstance{
					ObjectMeta: metav1.ObjectMeta{
						Name:      instanceName,
						Namespace: namespace,
					},
					Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
						EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
							ValueFrom: &corev1.EnvVarSource{
								SecretKeyRef: &corev1.SecretKeySelector{
									LocalObjectReference: corev1.LocalObjectReference{
										Name: secret.Name,
									},
									Key: "encryption-key",
								},
							},
						},
					},
				}
				Expect(k8sClient.Create(ctx, instance)).To(Succeed())

				// Wait for deployment to be created
				deployment := &appsv1.Deployment{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, deployment)
				}, timeout, interval).Should(Succeed())
			})

			AfterEach(func() {
				if instance != nil {
					_ = k8sClient.Delete(ctx, instance)
				}
				if secret != nil {
					_ = k8sClient.Delete(ctx, secret)
				}
			})

			It("Should add static API key hash annotation to pod template", func() {
				deployment := &appsv1.Deployment{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, deployment)
				}, timeout, interval).Should(Succeed())

				// Verify the hash annotation exists
				annotations := deployment.Spec.Template.Annotations
				Expect(annotations).To(HaveKey("pocketid.internal/static-api-key-hash"))
				Expect(annotations["pocketid.internal/static-api-key-hash"]).NotTo(BeEmpty())
			})

			It("Should update hash annotation when secret is regenerated", func() {
				// Get the original hash annotation
				deployment := &appsv1.Deployment{}
				Eventually(func() error {
					return k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, deployment)
				}, timeout, interval).Should(Succeed())

				originalHash := deployment.Spec.Template.Annotations["pocketid.internal/static-api-key-hash"]
				Expect(originalHash).NotTo(BeEmpty())

				// Delete the static API key secret to trigger regeneration
				staticSecret := &corev1.Secret{}
				Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName + "-static-api-key",
					Namespace: namespace,
				}, staticSecret)).To(Succeed())

				Expect(k8sClient.Delete(ctx, staticSecret)).To(Succeed())

				// Wait for secret to be regenerated and hash to change
				Eventually(func() string {
					if err := k8sClient.Get(ctx, types.NamespacedName{
						Name:      instanceName,
						Namespace: namespace,
					}, deployment); err != nil {
						return ""
					}
					return deployment.Spec.Template.Annotations["pocketid.internal/static-api-key-hash"]
				}, timeout, interval).ShouldNot(Equal(originalHash))

				// Verify the new hash is not empty
				newHash := deployment.Spec.Template.Annotations["pocketid.internal/static-api-key-hash"]
				Expect(newHash).NotTo(BeEmpty())
				Expect(newHash).NotTo(Equal(originalHash))
			})
		})
	})

	Context("When creating a PocketIDInstance with spec.podTemplate", func() {
		const instanceName = "test-podtemplate"

		var instance *pocketidinternalv1alpha1.PocketIDInstance

		BeforeEach(func() {
			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						Value: "test-encryption-key-32chars!!!!!",
					},
					PodTemplate: &corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							InitContainers: []corev1.Container{
								{
									Name:    "init-db",
									Image:   "busybox:latest",
									Command: []string{"sh", "-c", "echo init"},
								},
							},
							Containers: []corev1.Container{
								{
									Name:  "sidecar",
									Image: "busybox:latest",
								},
							},
							Tolerations: []corev1.Toleration{
								{
									Key:      "node-role",
									Operator: corev1.TolerationOpEqual,
									Value:    "storage",
									Effect:   corev1.TaintEffectNoSchedule,
								},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
		})

		It("Should produce a Deployment accepted by the API server with initContainers and sidecars", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// pocket-id is first, sidecar is second
			Expect(deployment.Spec.Template.Spec.Containers).To(HaveLen(2))
			Expect(deployment.Spec.Template.Spec.Containers[0].Name).To(Equal("pocket-id"))
			Expect(deployment.Spec.Template.Spec.Containers[1].Name).To(Equal("sidecar"))

			// initContainer present
			Expect(deployment.Spec.Template.Spec.InitContainers).To(HaveLen(1))
			Expect(deployment.Spec.Template.Spec.InitContainers[0].Name).To(Equal("init-db"))

			// toleration present
			Expect(deployment.Spec.Template.Spec.Tolerations).To(HaveLen(1))
			Expect(deployment.Spec.Template.Spec.Tolerations[0].Key).To(Equal("node-role"))
		})

		It("Should not carry podTemplate labels/annotations onto the pod template", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Operator-managed labels must be present
			Expect(deployment.Spec.Template.Labels).To(HaveKeyWithValue("app.kubernetes.io/name", "pocket-id"))
			Expect(deployment.Spec.Template.Labels).To(HaveKeyWithValue("app.kubernetes.io/instance", instanceName))
		})
	})

	Context("When using persistence path, subPath, and extraVolumeMounts", func() {
		const instanceName = "test-persistence-mount-opts"

		var instance *pocketidinternalv1alpha1.PocketIDInstance
		var secret *corev1.Secret
		var configMap *corev1.ConfigMap

		BeforeEach(func() {
			secret = &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-secret",
					Namespace: namespace,
				},
				Data: map[string][]byte{
					"encryption-key": []byte("test-encryption-key-value"),
				},
			}
			Expect(k8sClient.Create(ctx, secret)).To(Succeed())

			configMap = &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName + "-extra",
					Namespace: namespace,
				},
				Data: map[string]string{
					"config.yaml": "key: value",
				},
			}
			Expect(k8sClient.Create(ctx, configMap)).To(Succeed())

			instance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{
					Name:      instanceName,
					Namespace: namespace,
				},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{
						ValueFrom: &corev1.EnvVarSource{
							SecretKeyRef: &corev1.SecretKeySelector{
								LocalObjectReference: corev1.LocalObjectReference{
									Name: secret.Name,
								},
								Key: "encryption-key",
							},
						},
					},
					Persistence: pocketidinternalv1alpha1.PersistenceConfig{
						Enabled: false,
						Path:    "/custom/data",
						SubPath: "pocket-id",
						ExtraVolumeMounts: []corev1.VolumeMount{
							{
								Name:      "extra-config",
								MountPath: "/etc/extra",
								ReadOnly:  true,
							},
						},
					},
					PodTemplate: &corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Volumes: []corev1.Volume{
								{
									Name: "extra-config",
									VolumeSource: corev1.VolumeSource{
										ConfigMap: &corev1.ConfigMapVolumeSource{
											LocalObjectReference: corev1.LocalObjectReference{
												Name: configMap.Name,
											},
										},
									},
								},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, instance)).To(Succeed())
		})

		AfterEach(func() {
			if instance != nil {
				_ = k8sClient.Delete(ctx, instance)
			}
			if secret != nil {
				_ = k8sClient.Delete(ctx, secret)
			}
			if configMap != nil {
				_ = k8sClient.Delete(ctx, configMap)
			}
		})

		It("Should create a valid Deployment with custom path, subPath, and extra volume mounts", func() {
			deployment := &appsv1.Deployment{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      instanceName,
					Namespace: namespace,
				}, deployment)
			}, timeout, interval).Should(Succeed())

			// Verify the pocket-id container has data, extra, and tmpfs mounts
			volumeMounts := deployment.Spec.Template.Spec.Containers[0].VolumeMounts
			Expect(volumeMounts).To(HaveLen(4)) // + tmp and cache on tmpfs

			// Data mount with custom path and subPath
			Expect(volumeMounts[0].Name).To(Equal("data"))
			Expect(volumeMounts[0].MountPath).To(Equal("/custom/data"))
			Expect(volumeMounts[0].SubPath).To(Equal("pocket-id"))

			// Extra volume mount
			Expect(volumeMounts[1].Name).To(Equal("extra-config"))
			Expect(volumeMounts[1].MountPath).To(Equal("/etc/extra"))
			Expect(volumeMounts[1].ReadOnly).To(BeTrue())

			// Verify volumes include both data and extra-config
			volumeNames := map[string]bool{}
			for _, v := range deployment.Spec.Template.Spec.Volumes {
				volumeNames[v.Name] = true
			}
			Expect(volumeNames).To(HaveKey("data"))
			Expect(volumeNames).To(HaveKey("extra-config"))
		})
	})
})

// spec.image is resolved by the controller rather than by a CRD schema default. These
// specs run against a real API server loading the generated CRD, which is the only place
// that distinction is observable: the fake client the unit tests use never applies
// OpenAPI defaults, so it cannot tell a stamped default from a resolved one.
var _ = Describe("PocketIDInstance image defaulting", func() {
	const (
		timeout  = time.Second * 10
		interval = time.Millisecond * 250
	)

	var (
		ctx       context.Context
		namespace string
		inst      *pocketidinternalv1alpha1.PocketIDInstance
	)

	newInstance := func(name, image string) *pocketidinternalv1alpha1.PocketIDInstance {
		return &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: namespace,
			},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
				Image:         image,
				AppURL:        "https://auth.example.com",
				EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key-32chars!!!!!"},
			},
		}
	}

	// containerImage reports the image the operator put on the pocket-id container, once
	// the Deployment exists.
	containerImage := func() string {
		deployment := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, types.NamespacedName{
			Name:      inst.Name,
			Namespace: namespace,
		}, deployment); err != nil {
			return ""
		}
		if len(deployment.Spec.Template.Spec.Containers) == 0 {
			return ""
		}
		return deployment.Spec.Template.Spec.Containers[0].Image
	}

	BeforeEach(func() {
		ctx = context.Background()
		namespace = defaultNamespace
	})

	AfterEach(func() {
		if inst != nil {
			_ = k8sClient.Delete(ctx, inst)
			inst = nil
		}
	})

	Context("When creating a PocketIDInstance without spec.image", func() {
		BeforeEach(func() {
			inst = newInstance("test-unpinned-image-instance", "")
			Expect(k8sClient.Create(ctx, inst)).To(Succeed())
		})

		// The bug this replaced: a +kubebuilder:default on spec.image made the API server
		// write the operator's image into the stored object at creation and never revisit
		// it, so the instance stayed on that image through every later operator upgrade.
		// The stored spec must come back exactly as it was submitted.
		It("Should not have an image stamped into the stored spec", func() {
			stored := &pocketidinternalv1alpha1.PocketIDInstance{}
			Eventually(func() error {
				return k8sClient.Get(ctx, types.NamespacedName{
					Name:      inst.Name,
					Namespace: namespace,
				}, stored)
			}, timeout, interval).Should(Succeed())

			Expect(stored.Spec.Image).To(BeEmpty(),
				"the API server defaulted spec.image; it would then be frozen at this value for the life of the instance")
		})

		// Leaving spec.image empty is how an instance opts into following the operator, so
		// the workload has to run the current release's image.
		It("Should run the operator's default image", func() {
			Eventually(containerImage, timeout, interval).Should(Equal(instancectrl.DefaultPocketIDImage))
		})
	})

	Context("When creating a PocketIDInstance that pins spec.image", func() {
		const pinned = "ghcr.io/pocket-id/pocket-id:v3.6.0"

		BeforeEach(func() {
			inst = newInstance("test-pinned-image-instance", pinned)
			Expect(k8sClient.Create(ctx, inst)).To(Succeed())
		})

		It("Should run the pinned image rather than the operator default", func() {
			Eventually(containerImage, timeout, interval).Should(Equal(pinned))
		})
	})
})
