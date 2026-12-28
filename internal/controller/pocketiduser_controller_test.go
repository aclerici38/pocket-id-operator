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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	pocketidinternalv1alpha1 "github.com/aclerici38/pocket-id-operator/api/v1alpha1"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid/pocketidtest"
)

var _ = Describe("PocketIDUser Controller", func() {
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

	// The configuration nearly every real deployment has: no instanceSelector at all.
	// SelectInstance lists cluster-wide and returns the single instance, so the resource must
	// reconcile against it rather than reporting a missing or ambiguous selection. The e2e
	// suite now names an instance on every resource, so without this the selectorless path
	// would go entirely uncovered.
	Context("When exactly one instance exists and the resource selects none", func() {
		const soleInstanceNS = "sole-instance"

		var (
			soleNamespace *corev1.Namespace
			soleInstance  *pocketidinternalv1alpha1.PocketIDInstance
		)

		BeforeEach(func() {
			soleNamespace = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: soleInstanceNS}}
			Expect(k8sClient.Create(ctx, soleNamespace)).To(Succeed())

			soleInstance = &pocketidinternalv1alpha1.PocketIDInstance{
				ObjectMeta: metav1.ObjectMeta{Name: "sole-instance", Namespace: soleInstanceNS},
				Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{
					EncryptionKey: &pocketidinternalv1alpha1.SensitiveValue{Value: "test-encryption-key-9012"},
				},
			}
			Expect(k8sClient.Create(ctx, soleInstance)).To(Succeed())
		})

		AfterEach(func() {
			if soleInstance != nil {
				_ = k8sClient.Delete(ctx, soleInstance)
			}
			if soleNamespace != nil {
				_ = k8sClient.Delete(ctx, soleNamespace)
			}
		})

		It("should resolve the only instance for a user with no instanceSelector", func() {
			// The assertion below only means anything while the selection is unambiguous,
			// so prove that first rather than assuming the suite left nothing behind.
			instances := &pocketidinternalv1alpha1.PocketIDInstanceList{}
			Expect(k8sClient.List(ctx, instances)).To(Succeed())
			Expect(instances.Items).To(HaveLen(1),
				"this spec needs exactly one instance cluster-wide; another spec leaked one")

			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "no-selector-user", Namespace: namespace},
				// InstanceSelector deliberately omitted.
			}
			Expect(k8sClient.Create(ctx, user)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, user) })

			// envtest has no Pocket-ID behind the instance, so the reconcile cannot finish.
			// What matters is that it fails *past* selection: any reason other than
			// InstanceSelectionError proves the nil selector resolved to the sole instance.
			Eventually(func() string {
				updated := &pocketidinternalv1alpha1.PocketIDUser{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: user.Name, Namespace: namespace}, updated); err != nil {
					return ""
				}
				cond := meta.FindStatusCondition(updated.Status.Conditions, "Ready")
				if cond == nil {
					return ""
				}
				return cond.Reason
			}, timeout, interval).ShouldNot(SatisfyAny(BeEmpty(), Equal("InstanceSelectionError")))
		})
	})

	// Resyncs are 10 minutes apart, so each step only passes in time if its own event triggers the reconcile.
	It("should generate login codes on creation and by annotation, and drop one whose Secret is deleted", func() {
		var codes, patches atomic.Int32
		pocketID := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/one-time-access-token"):
				pocketidtest.WriteJSON(w, http.StatusCreated, map[string]string{"token": fmt.Sprintf("code-%d", codes.Add(1))})
			case r.Method == http.MethodPost:
				pocketidtest.WriteJSON(w, http.StatusCreated, map[string]string{"id": "user-id"})
			case r.Method == http.MethodPatch:
				patches.Add(1)
				pocketidtest.WriteJSON(w, http.StatusOK, map[string]string{"id": "user-id"})
			default:
				pocketidtest.WriteJSON(w, http.StatusOK, []any{})
			}
		}))
		DeferCleanup(pocketID.Close)

		apiKey := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "login-code-api-key", Namespace: namespace},
			StringData: map[string]string{"token": "key"},
		}
		labels := map[string]string{"test": "login-code"}
		instance := &pocketidinternalv1alpha1.PocketIDInstance{
			ObjectMeta: metav1.ObjectMeta{Name: "login-code", Namespace: namespace, Labels: labels},
			Spec: pocketidinternalv1alpha1.PocketIDInstanceSpec{External: &pocketidinternalv1alpha1.ExternalInstanceConfig{
				URL: pocketID.URL,
				APIKeySecretRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: apiKey.Name}, Key: "token",
				},
			}},
		}
		user := &pocketidinternalv1alpha1.PocketIDUser{
			ObjectMeta: metav1.ObjectMeta{Name: "login-code-user", Namespace: namespace},
			Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{InstanceSelector: &metav1.LabelSelector{MatchLabels: labels}, LoginCodeOnCreate: true},
		}
		for _, obj := range []client.Object{apiKey, instance, user} {
			Expect(k8sClient.Create(ctx, obj)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
				Eventually(func() bool {
					return errors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))
				}, timeout, interval).Should(BeTrue())
			})
			if obj == instance {
				Eventually(func() bool {
					_ = k8sClient.Get(ctx, client.ObjectKeyFromObject(instance), instance)
					return meta.IsStatusConditionTrue(instance.Status.Conditions, "Ready")
				}, timeout, interval).Should(BeTrue())
			}
		}

		secret := &corev1.Secret{}
		expectCode := func(want string) {
			GinkgoHelper()
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(user), user)).To(Succeed())
				g.Expect(user.Annotations).To(BeEmpty())
				g.Expect(user.Status.LoginCode).NotTo(BeNil())
				g.Expect(k8sClient.Get(ctx, types.NamespacedName{Name: user.Status.LoginCode.SecretName, Namespace: namespace}, secret)).To(Succeed())
				g.Expect(string(secret.Data["code"])).To(Equal(want))
			}, timeout, interval).Should(Succeed())
		}
		expectCode("code-1")
		// Creating the user's own Secrets must not push it again.
		Consistently(patches.Load, time.Second).Should(BeEquivalentTo(1))

		base := user.DeepCopy()
		user.Annotations = map[string]string{"pocketid.internal/generate-login-code": "true"}
		Expect(k8sClient.Patch(ctx, user, client.MergeFrom(base))).To(Succeed())
		expectCode("code-2")

		Expect(k8sClient.Delete(ctx, secret)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(user), user)).To(Succeed())
			g.Expect(user.Status.LoginCode).To(BeNil())
		}, timeout, interval).Should(Succeed())
	})

	Context("UserID validation", func() {
		const (
			validID = "3f8a1c72-9b4d-4e61-8a0f-2c5d7e9b1a34"
			otherID = "8c2e5b41-7a3f-4d92-b6e8-1f0a3c5d7e91"
		)

		newUser := func(name, userID string) *pocketidinternalv1alpha1.PocketIDUser {
			return &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{UserID: userID},
			}
		}

		// mutate applies a spec change to the latest version of the resource and
		// returns the resulting API error, if any.
		mutate := func(name string, apply func(*pocketidinternalv1alpha1.PocketIDUser)) error {
			return retry.RetryOnConflict(retry.DefaultRetry, func() error {
				current := &pocketidinternalv1alpha1.PocketIDUser{}
				if err := k8sClient.Get(ctx, types.NamespacedName{Name: name, Namespace: namespace}, current); err != nil {
					return err
				}
				apply(current)
				return k8sClient.Update(ctx, current)
			})
		}

		createUser := func(name, userID string) {
			user := newUser(name, userID)
			Expect(k8sClient.Create(ctx, user)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, user) })
		}

		It("Should accept a lowercase UUID", func() {
			createUser("test-userid-valid", validID)
		})

		It("Should accept an omitted userID", func() {
			createUser("test-userid-omitted", "")
		})

		DescribeTable("Should reject a userID that is not a lowercase UUID",
			func(userID string) {
				err := k8sClient.Create(ctx, newUser("test-userid-invalid", userID))
				Expect(err).To(HaveOccurred())
				Expect(errors.IsInvalid(err)).To(BeTrue())
			},
			Entry("free-form text", "not-a-uuid"),
			Entry("uppercase hex", "3F8A1C72-9B4D-4E61-8A0F-2C5D7E9B1A34"),
			Entry("no hyphens", "3f8a1c729b4d4e618a0f2c5d7e9b1a34"),
			Entry("trailing characters", validID+"-extra"),
			Entry("non-hex characters", "zzzzzzzz-9b4d-4e61-8a0f-2c5d7e9b1a34"),
		)

		It("Should reject changing userID after creation", func() {
			const name = "test-userid-change"
			createUser(name, validID)

			err := mutate(name, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Spec.UserID = otherID })
			Expect(err).To(HaveOccurred())
			Expect(errors.IsInvalid(err)).To(BeTrue())
		})

		It("Should reject setting userID after creation", func() {
			const name = "test-userid-set"
			createUser(name, "")

			err := mutate(name, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Spec.UserID = validID })
			Expect(err).To(HaveOccurred())
			Expect(errors.IsInvalid(err)).To(BeTrue())
		})

		It("Should reject removing userID after creation", func() {
			const name = "test-userid-remove"
			createUser(name, validID)

			err := mutate(name, func(u *pocketidinternalv1alpha1.PocketIDUser) { u.Spec.UserID = "" })
			Expect(err).To(HaveOccurred())
			Expect(errors.IsInvalid(err)).To(BeTrue())
		})

		It("Should allow unrelated spec changes while userID is unchanged", func() {
			const name = "test-userid-unchanged"
			createUser(name, validID)

			Expect(mutate(name, func(u *pocketidinternalv1alpha1.PocketIDUser) {
				u.Spec.Locale = "de"
			})).To(Succeed())
		})
	})

	Context("API key scopes validation", func() {
		// Unstructured because omitempty drops an empty list from the typed object.
		newUser := func(name string, key map[string]any) *unstructured.Unstructured {
			key["name"] = "key"
			obj := &unstructured.Unstructured{Object: map[string]any{
				"metadata": map[string]any{"name": name, "namespace": namespace},
				"spec":     map[string]any{"apiKeys": []any{key}},
			}}
			obj.SetGroupVersionKind(pocketidinternalv1alpha1.GroupVersion.WithKind("PocketIDUser"))
			return obj
		}

		It("Should accept scopes", func() {
			user := newUser("test-scopes-set", map[string]any{"scopes": []any{"account:read", "users:read"}})
			Expect(k8sClient.Create(ctx, user)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, user) })
		})

		DescribeTable("Should reject",
			func(key map[string]any) {
				err := k8sClient.Create(ctx, newUser("test-scopes-invalid", key))
				Expect(err).To(HaveOccurred())
				Expect(errors.IsInvalid(err)).To(BeTrue())
			},
			Entry("missing scopes", map[string]any{}),
			Entry("an empty list of scopes", map[string]any{"scopes": []any{}}),
			Entry("duplicate scopes", map[string]any{"scopes": []any{"account:read", "account:read"}}),
		)
	})

	Context("API key name validation", func() {
		newUser := func(name, key string) *pocketidinternalv1alpha1.PocketIDUser {
			return &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDUserSpec{
					APIKeys: []pocketidinternalv1alpha1.APIKeySpec{{Name: key, Scopes: []string{"account:read"}}},
				},
			}
		}

		It("Should accept a name with hyphens and dots", func() {
			user := newUser("test-key-name-valid", "ci-key.v2")
			Expect(k8sClient.Create(ctx, user)).To(Succeed())
			DeferCleanup(func() { _ = k8sClient.Delete(ctx, user) })
		})

		DescribeTable("Should reject a name that can't be used in a Secret name",
			func(key string) {
				err := k8sClient.Create(ctx, newUser("test-key-name-invalid", key))
				Expect(errors.IsInvalid(err)).To(BeTrue(), "got %v", err)
				Expect(err.Error()).To(ContainSubstring("spec.apiKeys[0].name"))
			},
			Entry("uppercase", "CI-key"),
			Entry("space", "ci key"),
			Entry("underscore", "ci_key"),
			Entry("slash", "ci/key"),
			Entry("consecutive dots", "ci..key"),
			Entry("hyphen before a dot", "ci-.key"),
			Entry("hyphen after a dot", "ci.-key"),
		)
	})

	Context("List key uniqueness", func() {
		It("Should reject two API keys with the same name", func() {
			key := pocketidinternalv1alpha1.APIKeySpec{Name: "ci", Scopes: []string{"account:read"}}
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "test-duplicate-api-keys", Namespace: namespace},
				Spec:       pocketidinternalv1alpha1.PocketIDUserSpec{APIKeys: []pocketidinternalv1alpha1.APIKeySpec{key, key}},
			}
			err := k8sClient.Create(ctx, user)
			Expect(errors.IsInvalid(err)).To(BeTrue(), "got %v", err)
			Expect(err.Error()).To(ContainSubstring("spec.apiKeys[1]: Duplicate value"))
		})

		It("Should reject two custom claims with the same key", func() {
			user := &pocketidinternalv1alpha1.PocketIDUser{
				ObjectMeta: metav1.ObjectMeta{Name: "test-duplicate-claims", Namespace: namespace},
				Spec: pocketidinternalv1alpha1.PocketIDUserSpec{CustomClaims: []pocketidinternalv1alpha1.CustomClaim{
					{Key: "team", Value: "a"},
					{Key: "team", Value: "b"},
				}},
			}
			err := k8sClient.Create(ctx, user)
			Expect(errors.IsInvalid(err)).To(BeTrue(), "got %v", err)
			Expect(err.Error()).To(ContainSubstring("spec.customClaims[1]: Duplicate value"))
		})
	})
})
