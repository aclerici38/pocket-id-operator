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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

var _ = Describe("PocketIDCustomScope Controller", func() {
	const (
		timeout  = time.Second * 10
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

	Context("When no instance exists", func() {
		const resourceName = "test-scope-no-instance"

		AfterEach(func() {
			resource := &pocketidinternalv1alpha1.PocketIDCustomScope{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: namespace}, resource); err == nil {
				_ = k8sClient.Delete(ctx, resource)
			}
		})

		It("should set Ready condition to InstanceSelectionError", func() {
			resource := &pocketidinternalv1alpha1.PocketIDCustomScope{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDCustomScopeSpec{
					Key:         "read:orders",
					Description: "Read your orders",
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			Eventually(func() string {
				updated := &pocketidinternalv1alpha1.PocketIDCustomScope{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: namespace}, updated); err != nil {
					return ""
				}
				cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
				if cond == nil {
					return ""
				}
				return cond.Reason
			}, timeout, interval).Should(Equal("InstanceSelectionError"))
		})
	})

	Context("Validation", func() {
		It("should reject changing the immutable key", func() {
			resource := &pocketidinternalv1alpha1.PocketIDCustomScope{
				ObjectMeta: metav1.ObjectMeta{Name: "test-scope-immutable", Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDCustomScopeSpec{Key: "read:orders", Description: "Read your orders"},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

			// The controller adds its finalizer shortly after creation.
			Eventually(func(g Gomega) string {
				current := &pocketidinternalv1alpha1.PocketIDCustomScope{}
				g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "test-scope-immutable", Namespace: namespace}, current)).To(Succeed())

				current.Spec.Key = "write:orders"
				err := k8sClient.Update(ctx, current)
				g.Expect(err).To(HaveOccurred())
				return err.Error()
			}, timeout, interval).Should(ContainSubstring("key is immutable"))
		})

		It("should reject a key with invalid scope-token characters", func() {
			resource := &pocketidinternalv1alpha1.PocketIDCustomScope{
				ObjectMeta: metav1.ObjectMeta{Name: "test-scope-invalid-key", Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDCustomScopeSpec{Key: "read orders", Description: "Read your orders"},
			}
			err := k8sClient.Create(ctx, resource)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("should match"))
		})
	})
})
