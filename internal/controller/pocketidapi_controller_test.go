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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
)

var _ = Describe("PocketIDAPI Controller", func() {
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

	Context("Validation", func() {
		It("should reject changing the immutable resource field", func() {
			resource := &pocketidinternalv1alpha1.PocketIDAPI{
				ObjectMeta: metav1.ObjectMeta{Name: "test-api-immutable", Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDAPISpec{Resource: "https://orders.example.com"},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })

			// The controller adds its finalizer shortly after creation.
			Eventually(func(g Gomega) string {
				current := &pocketidinternalv1alpha1.PocketIDAPI{}
				g.Expect(k8sClient.Get(ctx, types.NamespacedName{
					Name:      "test-api-immutable",
					Namespace: namespace,
				}, current)).To(Succeed())

				current.Spec.Resource = "https://changed.example.com"
				err := k8sClient.Update(ctx, current)
				g.Expect(err).To(HaveOccurred())
				return err.Error()
			}, timeout, interval).Should(ContainSubstring("resource is immutable"))
		})

		It("should defer reserved permission key validation to Pocket ID", func() {
			resource := &pocketidinternalv1alpha1.PocketIDAPI{
				ObjectMeta: metav1.ObjectMeta{Name: "test-api-reserved-key", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDAPISpec{
					Resource: "https://reserved.example.com",
					Permissions: []pocketidinternalv1alpha1.APIPermission{
						{Key: "openid", Name: "Bad"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, resource) })
		})

		It("should reject a permission key with invalid scope-token characters", func() {
			resource := &pocketidinternalv1alpha1.PocketIDAPI{
				ObjectMeta: metav1.ObjectMeta{Name: "test-api-invalid-key", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDAPISpec{
					Resource: "https://invalid.example.com",
					Permissions: []pocketidinternalv1alpha1.APIPermission{
						{Key: "read orders", Name: "Bad"},
					},
				},
			}
			err := k8sClient.Create(ctx, resource)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("should match"))
		})

		It("should require exactly one client for token exchange", func() {
			for _, exchange := range []pocketidinternalv1alpha1.APITokenExchange{{}, {ClientName: "orders", ClientID: "orders"}} {
				err := k8sClient.Create(ctx, &pocketidinternalv1alpha1.PocketIDAPI{
					ObjectMeta: metav1.ObjectMeta{Name: "test-api-token-exchange", Namespace: namespace},
					Spec:       pocketidinternalv1alpha1.PocketIDAPISpec{Resource: "https://exchange.example.com", TokenExchange: &exchange},
				})
				Expect(err).To(MatchError(ContainSubstring("exactly one of clientRef, clientName, or clientID")))
			}
		})

		It("should reject clientPermissions on a public OIDC client", func() {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "test-public-client-m2m", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					IsPublic: true,
					APIAccess: []pocketidinternalv1alpha1.OIDCClientAPIAccess{{
						APIRef:            pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
						ClientPermissions: []string{"sync:orders"},
					}},
				},
			}
			err := k8sClient.Create(ctx, oidcClient)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("confidential client"))
		})

		It("should allow delegatedPermissions on a public OIDC client", func() {
			oidcClient := &pocketidinternalv1alpha1.PocketIDOIDCClient{
				ObjectMeta: metav1.ObjectMeta{Name: "test-public-client-delegated", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDOIDCClientSpec{
					IsPublic: true,
					APIAccess: []pocketidinternalv1alpha1.OIDCClientAPIAccess{{
						APIRef:               pocketidinternalv1alpha1.NamespacedAPIReference{Name: "orders"},
						DelegatedPermissions: []string{"read:orders"},
					}},
				},
			}
			Expect(k8sClient.Create(ctx, oidcClient)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, oidcClient) })
		})
	})
})
