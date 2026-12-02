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
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/controller/common"
)

var _ = Describe("Instance selection", func() {
	DescribeTable("sets Ready to InstanceSelectionError when no instance exists",
		func(newResource func(metav1.ObjectMeta) common.ConditionedResource) {
			resource := newResource(metav1.ObjectMeta{Name: "test-no-instance", Namespace: defaultNamespace})
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

			Eventually(func(g Gomega) string {
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(resource), resource)).To(Succeed())
				cond := meta.FindStatusCondition(*resource.GetConditions(), "Ready")
				g.Expect(cond).NotTo(BeNil())
				return cond.Reason
			}, 10*time.Second, 250*time.Millisecond).Should(Equal("InstanceSelectionError"))
		},
		Entry("PocketIDUserGroup", func(m metav1.ObjectMeta) common.ConditionedResource {
			return &pocketidinternalv1alpha1.PocketIDUserGroup{ObjectMeta: m,
				Spec: pocketidinternalv1alpha1.PocketIDUserGroupSpec{Name: "example-group", FriendlyName: "Example Group"}}
		}),
		Entry("PocketIDOIDCClient", func(m metav1.ObjectMeta) common.ConditionedResource {
			return &pocketidinternalv1alpha1.PocketIDOIDCClient{ObjectMeta: m}
		}),
		Entry("PocketIDAPI", func(m metav1.ObjectMeta) common.ConditionedResource {
			return &pocketidinternalv1alpha1.PocketIDAPI{ObjectMeta: m,
				Spec: pocketidinternalv1alpha1.PocketIDAPISpec{Name: "Orders API", Resource: "https://orders.example.com"}}
		}),
		Entry("PocketIDCustomScope", func(m metav1.ObjectMeta) common.ConditionedResource {
			return &pocketidinternalv1alpha1.PocketIDCustomScope{ObjectMeta: m,
				Spec: pocketidinternalv1alpha1.PocketIDCustomScopeSpec{Key: "read:orders", Description: "Read your orders"}}
		}),
		Entry("PocketIDClaimMappingPolicy", func(m metav1.ObjectMeta) common.ConditionedResource {
			return &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{ObjectMeta: m,
				Spec: pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{InheritBuiltIn: true}}
		}),
	)
})
