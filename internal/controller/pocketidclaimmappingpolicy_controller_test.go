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

var _ = Describe("PocketIDClaimMappingPolicy Controller", func() {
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

	policyWith := func(name string, mapping pocketidinternalv1alpha1.ClaimMapping) *pocketidinternalv1alpha1.PocketIDClaimMappingPolicy {
		return &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{
				ClaimMappings: []pocketidinternalv1alpha1.ClaimMapping{mapping},
			},
		}
	}

	Context("When no instance exists", func() {
		const resourceName = "test-policy-no-instance"

		AfterEach(func() {
			resource := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: resourceName, Namespace: namespace}, resource); err == nil {
				_ = k8sClient.Delete(ctx, resource)
			}
		})

		It("should set Ready condition to InstanceSelectionError", func() {
			resource := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: resourceName, Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDClaimMappingPolicySpec{InheritBuiltIn: true},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())

			Eventually(func() string {
				updated := &pocketidinternalv1alpha1.PocketIDClaimMappingPolicy{}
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
		It("should reject a mapping that targets no token", func() {
			err := k8sClient.Create(ctx, policyWith("test-policy-no-target", pocketidinternalv1alpha1.ClaimMapping{
				ClaimName: "tier", SourceType: "static", SourceValue: "gold", Scopes: []string{"profile"},
			}))
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("at least one of accessToken, idToken or userInfo must be true"))
		})

		It("should reject a \"*\" claim name outside a custom_claim mapping", func() {
			err := k8sClient.Create(ctx, policyWith("test-policy-wildcard", pocketidinternalv1alpha1.ClaimMapping{
				ClaimName: "*", SourceType: "static", SourceValue: "gold", Scopes: []string{"profile"}, IDToken: true,
			}))
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring(`claimName "*" requires sourceType custom_claim`))
		})

		It("should reject an OIDC client policy ref that sets more than one target", func() {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "test-client-policy-ref-two", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					ClaimMappingPolicyRef: &pocketidinternalv1alpha1.NamespacedClaimMappingPolicyReference{Name: "orders", PolicyName: "Orders"},
				},
			}
			err := k8sClient.Create(ctx, oidcClient)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("exactly one of name, policyName, or policyID must be set"))
		})

		It("should reject an OIDC client policy ref namespace without a name", func() {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "test-client-policy-ref-ns", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					ClaimMappingPolicyRef: &pocketidinternalv1alpha1.NamespacedClaimMappingPolicyReference{PolicyID: "abc", Namespace: "other"},
				},
			}
			err := k8sClient.Create(ctx, oidcClient)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("namespace may only be set together with name"))
		})
	})
})
