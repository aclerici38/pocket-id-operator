//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"time"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/aclerici38/pocket-id-operator/internal/pocketid"

	"github.com/aclerici38/pocket-id-operator/internal/controller/user"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("PocketIDUser", Ordered, func() {
	Context("Minimal User", func() {
		const userName = "test-minimal-user"

		BeforeAll(func() {
			createUser(UserOptions{Name: userName})
		})

		It("should become Ready", func() {
			waitForReady("pocketiduser", userName, userNS)
		})

		It("should set userID in status", func() {
			waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")
		})

		It("should set userInfoSecretName in status", func() {
			waitForStatusField("pocketiduser", userName, userNS,
				".status.userInfoSecretName", userName+"-user-data")
		})

		It("should default username to CR name", func() {
			secretName := userName + "-user-data"
			Expect(secretData(secretName, userNS, "username")).To(Equal(userName))
		})

		It("should leave email unset", func() {
			Expect(secretData(userName+"-user-data", userNS, "email")).To(BeEmpty())
		})

		It("should set one-time login status fields", func() {
			Eventually(func(g Gomega) {
				token := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginToken")
				loginURL := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginURL")
				expiresAt := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginExpiresAt")
				g.Expect(token).NotTo(BeEmpty())
				g.Expect(loginURL).To(ContainSubstring("/lc/"))
				g.Expect(loginURL).To(ContainSubstring(token))
				g.Expect(expiresAt).NotTo(BeEmpty())
			}).Should(Succeed())
		})
	})

	// Pocket-ID requires an email by default, and the operator must not invent one to get past it.
	Context("Required Email", func() {
		const instance = "require-email-instance"
		const userName = "test-require-email-user"
		labels := map[string]string{"e2e-instance": "require-email"}

		It("should reject a user without an email until one is set", func() {
			cleanupDeferred(func() {
				_ = deleteObjectAndWait("pocketiduser", userName, userNS, time.Minute)
				_ = deleteObjectAndWait("pocketidinstance", instance, instanceNS, 2*time.Minute)
			})
			createInstanceAndWaitReady(InstanceOptions{Name: instance, Labels: labels})

			createUser(UserOptions{Name: userName, InstanceSelector: labels})
			waitForConditionReason("pocketiduser", userName, userNS, "Ready", "ReconcileError")

			createUserAndWaitReady(UserOptions{Name: userName, InstanceSelector: labels, Email: userName + "@example.com"})
		})
	})

	Context("Explicit Values", func() {
		const userName = "test-explicit-user"

		BeforeAll(func() {
			createUserAndWaitReady(UserOptions{
				Name:        userName,
				Username:    "explicit-username",
				FirstName:   "John",
				LastName:    "Doe",
				Email:       "john.doe@example.com",
				DisplayName: "John Doe",
				Admin:       new(false),
			})
		})

		It("should reflect provided values in secret", func() {
			secretName := userName + "-user-data"
			Expect(secretData(secretName, userNS, "username")).To(Equal("explicit-username"))
			Expect(secretData(secretName, userNS, "email")).To(Equal("john.doe@example.com"))
			Expect(secretData(secretName, userNS, "displayName")).To(Equal("John Doe"))
		})

		It("should not show isAdmin when false", func() {
			output := getField("pocketiduser", userName, userNS, ".status.isAdmin")
			Expect(output).To(BeEmpty())
		})
	})

	Context("Admin User", func() {
		const userName = "test-admin-user"

		BeforeAll(func() {
			createUserAndWaitReady(UserOptions{
				Name:  userName,
				Admin: new(true),
			})
		})

		It("should set isAdmin true in status", func() {
			output := getField("pocketiduser", userName, userNS, ".status.isAdmin")
			Expect(output).To(Equal("true"))
		})
	})

	Context("User Updates", func() {
		const userName = "test-update-user"

		BeforeAll(func() {
			createUserAndWaitReady(UserOptions{
				Name:      userName,
				FirstName: "Original",
				Admin:     new(false),
			})
		})

		It("should update when spec changes", func() {
			By("updating user to admin")
			createUser(UserOptions{
				Name:      userName,
				FirstName: "Updated",
				Admin:     new(true),
			})

			By("verifying isAdmin becomes true")
			Eventually(func(g Gomega) {
				output := getField("pocketiduser", userName, userNS, ".status.isAdmin")
				g.Expect(output).To(Equal("true"))
			}).Should(Succeed())
		})
	})

	Context("UserInfoSecretRef", func() {
		It("should merge secret values with explicit overrides", func() {
			const userName = "test-secret-override-user"
			const secretName = "user-info-source"

			By("creating a secret with user info")
			applyYAML(createSecretYAML(secretName, userNS, map[string]string{
				"username":    "secret-username",
				"firstName":   "Secret",
				"lastName":    "User",
				"email":       "secret@example.com",
				"displayName": "Secret User",
			}))

			By("creating a user referencing the secret with overrides")
			createUserAndWaitReady(UserOptions{
				Name:           userName,
				UserInfoSecret: secretName,
				Username:       "override-username",
				DisplayName:    "Override Name",
			})

			By("verifying overrides take precedence")
			outSecret := userName + "-user-data"
			Expect(secretData(outSecret, userNS, "username")).To(Equal("override-username"))
			Expect(secretData(outSecret, userNS, "displayName")).To(Equal("Override Name"))

			By("verifying secret defaults are used for non-overridden values")
			Expect(secretData(outSecret, userNS, "firstName")).To(Equal("Secret"))
			Expect(secretData(outSecret, userNS, "lastName")).To(Equal("User"))
			Expect(secretData(outSecret, userNS, "email")).To(Equal("secret@example.com"))
		})

		It("should apply defaults for missing keys in partial secret", func() {
			const userName = "test-partial-secret-user"
			const secretName = "partial-user-info"

			By("creating a secret with only some fields")
			applyYAML(createSecretYAML(secretName, userNS, map[string]string{
				"firstName": "Partial",
				"lastName":  "User",
				"email":     "partial@example.com",
			}))

			By("creating a user referencing the partial secret")
			createUserAndWaitReady(UserOptions{
				Name:           userName,
				UserInfoSecret: secretName,
			})

			By("verifying defaults are applied for missing keys")
			outSecret := userName + "-user-data"
			Expect(secretData(outSecret, userNS, "firstName")).To(Equal("Partial"))
			Expect(secretData(outSecret, userNS, "lastName")).To(Equal("User"))
			Expect(secretData(outSecret, userNS, "email")).To(Equal("partial@example.com"))
			Expect(secretData(outSecret, userNS, "username")).To(Equal(userName))
			Expect(secretData(outSecret, userNS, "displayName")).To(Equal("Partial User"))
		})

		It("should apply defaults for empty string values", func() {
			const userName = "test-empty-secret-user"
			const secretName = "empty-user-info"

			By("creating a secret with empty values")
			applyYAML(createSecretYAML(secretName, userNS, map[string]string{
				"username":    "",
				"firstName":   "",
				"lastName":    "",
				"email":       "",
				"displayName": "",
			}))

			By("creating a user referencing the empty secret")
			createUserAndWaitReady(UserOptions{
				Name:           userName,
				UserInfoSecret: secretName,
			})

			By("verifying defaults are applied")
			outSecret := userName + "-user-data"
			Expect(secretData(outSecret, userNS, "username")).To(Equal(userName))
			Expect(secretData(outSecret, userNS, "firstName")).To(Equal(userName))
			Expect(secretData(outSecret, userNS, "email")).To(BeEmpty())
		})
	})

	Context("API Keys", func() {
		It("should create API key and store token in secret", func() {
			const userName = "test-apikey-user"
			const apiKeyName = "my-api-key"

			createUserAndWaitReady(UserOptions{
				Name:  userName,
				Admin: new(false),
				APIKeys: []APIKeySpec{
					{Name: apiKeyName, Description: "Test API key", Scopes: []string{"account:read"}},
				},
			})

			By("verifying API key appears in status")
			Eventually(func(g Gomega) {
				output := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].name")
				g.Expect(output).To(Equal(apiKeyName))
			}).Should(Succeed())

			By("verifying API key has ID from Pocket-ID")
			output := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")
			Expect(output).NotTo(BeEmpty())

			By("verifying secret was created with token")
			secretName := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].secretName")
			Expect(secretName).NotTo(BeEmpty())
			waitForSecretKey(secretName, userNS, "token")
		})

		It("should create API key owned by the target user", func() {
			const userName = "test-apikey-owner-user"
			const apiKeyName = "owner-key"

			createUserAndWaitReady(UserOptions{
				Name:  userName,
				Admin: new(false),
				APIKeys: []APIKeySpec{
					{Name: apiKeyName, Description: "Owner API key", Scopes: []string{"account:read"}},
				},
			})

			By("getting secret name and token")
			secretName := getField("pocketiduser", userName, userNS,
				fmt.Sprintf(".status.apiKeys[?(@.name=='%s')].secretName", apiKeyName))
			Expect(secretName).NotTo(BeEmpty())

			token := secretData(secretName, userNS, "token")
			Expect(token).NotTo(BeEmpty())

			By("verifying the token authenticates as that user")
			Expect(pocketIDUsernameForAPIKey(token)).To(Equal(userName))

			By("renewing the same key when its token Secret is lost")
			id := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")
			deleteObject("secret", secretName, userNS)
			Eventually(func() string { return getField("secret", secretName, userNS, ".data.token") }).ShouldNot(BeEmpty())
			Expect(pocketIDUsernameForAPIKey(secretData(secretName, userNS, "token"))).To(Equal(userName))
			Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")).To(Equal(id))
			Expect(pocketIDStatusForAPIKey(token, "/api/users/me")).To(Equal(http.StatusUnauthorized))
		})

		It("should recover an issuance that stopped before saving its token", func() {
			const name = "test-apikey-recovery"
			createUserAndWaitReady(UserOptions{Name: name})
			uid := getField("pocketiduser", name, userNS, ".metadata.uid")
			userID := getField("pocketiduser", name, userNS, ".status.userID")
			var issued pid.APIKeyResponseDto
			ctx, cancel := testCtx()
			defer cancel()
			By("leaving a pending issuance in Pocket ID")
			Expect(pocketID.WithUserSession(ctx, userID, time.Minute, func(session *pid.Client) error {
				var err error
				issued, err = pid.Decode[pid.APIKeyResponseDto](session.CreateAPIKey(ctx, pid.APIKeyCreateDto{Name: "key", Description: pocketid.NullIfEmpty("pocketid.internal/pending/" + uid + "/key"), Scopes: []string{"account:read"}, ExpiresAt: time.Now().Add(24 * time.Hour)}))
				return err
			})).To(Succeed())
			Expect(patchObject("pocketiduser", name, userNS, `{"spec":{"apiKeys":[{"name":"key","scopes":["account:read"]}]}}`)).To(Succeed())
			waitForReconciled("pocketiduser", name, userNS)
			Expect(getField("pocketiduser", name, userNS, ".status.apiKeys[0].id")).NotTo(Equal(issued.APIKey.ID))
			Expect(pocketIDUsernameForAPIKey(secretData(name+"-key-key", userNS, "token"))).To(Equal(name))
			Expect(pocketIDStatusForAPIKey(issued.Token, "/api/users/me")).To(Equal(http.StatusUnauthorized))
		})

		It("should revoke an API key removed from spec or deleted with its user", func() {
			const userName = "test-apikey-revoke-user"

			createUserAndWaitReady(UserOptions{
				Name: userName,
				APIKeys: []APIKeySpec{
					{Name: "revoked-key", Description: "Revoked API key", Scopes: []string{"account:read"}},
					{Name: "deleted-key", Scopes: []string{"account:read"}},
				},
			})

			tokenFor := func(name string) string {
				return secretData(getField("pocketiduser", userName, userNS,
					fmt.Sprintf(".status.apiKeys[?(@.name=='%s')].secretName", name)), userNS, "token")
			}
			token, keptToken := tokenFor("revoked-key"), tokenFor("deleted-key")
			Expect(pocketIDUsernameForAPIKey(token)).To(Equal(userName))
			// A new operator process checks tokens against /api/features instead of starting a session.
			Expect(pocketIDStatusForAPIKey(token, "/api/features")).To(Equal(http.StatusOK))

			By("removing one key from spec")
			Expect(patchObject("pocketiduser", userName, userNS,
				`{"spec":{"apiKeys":[{"name":"deleted-key","scopes":["account:read"]}]}}`)).To(Succeed())
			Eventually(func(g Gomega) {
				g.Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[?(@.name=='revoked-key')]")).To(BeEmpty())
			}).Should(Succeed())

			By("verifying Pocket-ID no longer accepts its token, but still accepts the kept one")
			Expect(pocketIDStatusForAPIKey(token, "/api/users/me")).To(Equal(http.StatusUnauthorized))
			Expect(pocketIDStatusForAPIKey(token, "/api/features")).To(Equal(http.StatusUnauthorized))
			Expect(pocketIDStatusForAPIKey(keptToken, "/api/users/me")).To(Equal(http.StatusOK))

			By("deleting the user, which stays in Pocket-ID")
			Expect(deleteObjectAndWait("pocketiduser", userName, userNS, time.Minute)).To(Succeed())
			Expect(pocketIDStatusForAPIKey(keptToken, "/api/users/me")).To(Equal(http.StatusUnauthorized))
		})

		It("should authorize a key for its scopes and nothing else", func() {
			const userName = "test-apikey-scoped-user"

			createUserAndWaitReady(UserOptions{
				Name:    userName,
				Admin:   new(true),
				APIKeys: []APIKeySpec{{Name: "scoped-key", Scopes: []string{"account:read", "users:read"}}},
			})

			token := secretData(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].secretName"), userNS, "token")
			Expect(pocketIDStatusForAPIKey(token, "/api/users/me")).To(Equal(http.StatusOK))
			Expect(pocketIDStatusForAPIKey(token, "/api/admin/users")).To(Equal(http.StatusOK))
			Expect(pocketIDStatusForAPIKey(token, "/api/admin/user-groups")).To(Equal(http.StatusForbidden))
		})

		It("should update a key's scopes in place, keeping its token", func() {
			const userName = "test-apikey-rescope-user"

			createUserAndWaitReady(UserOptions{
				Name:    userName,
				Admin:   new(true),
				APIKeys: []APIKeySpec{{Name: "rescoped-key", Scopes: []string{"account:read"}}},
			})
			keyID := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")
			token := secretData(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].secretName"), userNS, "token")
			Expect(pocketIDStatusForAPIKey(token, "/api/admin/users")).To(Equal(http.StatusForbidden))

			Expect(patchObject("pocketiduser", userName, userNS,
				`{"spec":{"apiKeys":[{"name":"rescoped-key","scopes":["account:read","users:read"]}]}}`)).To(Succeed())
			waitForReconciled("pocketiduser", userName, userNS)

			Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")).To(Equal(keyID))
			Expect(pocketIDStatusForAPIKey(token, "/api/admin/users")).To(Equal(http.StatusOK))
		})

		It("should renew a key when its expiry changes, replacing its token", func() {
			const userName = "test-apikey-renew-user"

			createUserAndWaitReady(UserOptions{
				Name:    userName,
				APIKeys: []APIKeySpec{{Name: "renewed-key", ExpiresAt: "2030-01-01T00:00:00Z", Scopes: []string{"account:read"}}},
			})
			keyID := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")
			secretName := getField("pocketiduser", userName, userNS, ".status.apiKeys[0].secretName")
			token := secretData(secretName, userNS, "token")

			Expect(patchObject("pocketiduser", userName, userNS,
				`{"spec":{"apiKeys":[{"name":"renewed-key","expiresAt":"2031-01-01T00:00:00Z","scopes":["account:read"]}]}}`)).To(Succeed())
			Eventually(func(g Gomega) {
				g.Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].expiresAt")).To(HavePrefix("2031-01-01"))
			}).Should(Succeed())

			Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")).To(Equal(keyID))
			Expect(pocketIDStatusForAPIKey(token, "/api/users/me")).To(Equal(http.StatusUnauthorized))
			Expect(pocketIDStatusForAPIKey(secretData(secretName, userNS, "token"), "/api/users/me")).To(Equal(http.StatusOK))
		})

		It("should narrow a key as soon as its owner is demoted", func() {
			const userName = "test-apikey-demoted-user"

			createUserAndWaitReady(UserOptions{
				Name:    userName,
				Admin:   new(true),
				APIKeys: []APIKeySpec{{Name: "demoted-key", Scopes: []string{"account:read", "users:read"}}},
			})
			token := secretData(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].secretName"), userNS, "token")
			Expect(pocketIDStatusForAPIKey(token, "/api/admin/users")).To(Equal(http.StatusOK))

			Expect(patchObject("pocketiduser", userName, userNS, `{"spec":{"admin":false}}`)).To(Succeed())
			Eventually(func() int {
				return pocketIDStatusForAPIKey(token, "/api/admin/users")
			}).Should(Equal(http.StatusForbidden))
			Expect(pocketIDStatusForAPIKey(token, "/api/users/me")).To(Equal(http.StatusOK))
		})

		DescribeTable("should report scopes Pocket-ID refuses to grant and recover once they are fixed",
			func(userName string, admin bool, scope string) {
				createUser(UserOptions{
					Name:    userName,
					Admin:   new(admin),
					APIKeys: []APIKeySpec{{Name: "refused-key", Scopes: []string{scope}}},
				})
				// The failure must be Pocket-ID refusing the key itself, not an earlier step such as
				// starting the session, which would leave status and Secret just as empty. Reason and
				// message are read together because a retry can overwrite the condition in between.
				Eventually(func(g Gomega) {
					obj, err := getObject("pocketiduser", userName, userNS)
					g.Expect(err).NotTo(HaveOccurred())
					g.Expect(conditionField(obj, "Ready", "reason")).To(Equal("APIKeyError"))
					g.Expect(conditionField(obj, "Ready", "message")).To(ContainSubstring("create API key"))
				}).Should(Succeed())
				Expect(getField("pocketiduser", userName, userNS, ".status.apiKeys[0].id")).To(BeEmpty())
				waitForSecretNotExists(userName+"-refused-key-key", userNS)

				Expect(patchObject("pocketiduser", userName, userNS,
					`{"spec":{"apiKeys":[{"name":"refused-key","scopes":["account:read"]}]}}`)).To(Succeed())
				waitForReady("pocketiduser", userName, userNS)
				waitForSecretKey(userName+"-refused-key-key", userNS, "token")
			},
			Entry("an admin scope on a non-admin", "test-apikey-refused-admin", false, "users:read"),
			Entry("a session-only scope", "test-apikey-refused-session", true, "account:api-keys:create"),
			Entry("an unknown scope", "test-apikey-refused-unknown", true, "not:a-scope"),
		)

		DescribeTable("should fail admission for",
			func(userName string, key APIKeySpec) {
				key.Name = "invalid-key"
				err := applyYAMLErr(buildUserYAML(UserOptions{Name: userName, APIKeys: []APIKeySpec{key}}))
				Expect(err).To(MatchError(ContainSubstring("spec.apiKeys[0]")))
			},
			Entry("a key without scopes", "test-apikey-no-scopes", APIKeySpec{}),
			Entry("an empty list of scopes", "test-apikey-empty-scopes", APIKeySpec{Scopes: []string{}}),
		)
	})

	Context("One-Time Login Token", func() {
		It("should store login details in status with future expiry", func() {
			const userName = "test-login-token-user"

			createUserAndWaitReady(UserOptions{Name: userName})

			Eventually(func(g Gomega) {
				token := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginToken")
				loginURL := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginURL")
				expiresAt := getField("pocketiduser", userName, userNS, ".status.oneTimeLoginExpiresAt")

				g.Expect(token).NotTo(BeEmpty())
				g.Expect(loginURL).To(ContainSubstring("/lc/"))
				g.Expect(loginURL).To(ContainSubstring(token))
				g.Expect(expiresAt).NotTo(BeEmpty())

				parsed, err := time.Parse(time.RFC3339, expiresAt)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(parsed.After(time.Now().Add(-time.Second))).To(BeTrue())
			}).Should(Succeed())
		})

		// Pocket-ID derives the login code's length from the TTL requested when minting
		// it: a TTL of 15m or less yields the short 6-character code built for the email
		// login flow, anything longer yields the long link code. The page behind
		// status.oneTimeLoginURL only submits a 6-character code when
		// emailOneTimeAccessAsUnauthenticatedEnabled is on, so a short code leaves the
		// link unusable in a browser even though the exchange endpoint still accepts it.
		// That is why the session-exchange test below cannot catch this on its own.
		It("should issue the long link login code", func() {
			const userName = "test-login-code-length"
			// Pocket-ID's shortTokenLength, the code the browser login page cannot submit.
			const shortLoginCodeLength = 6

			createUserAndWaitReady(UserOptions{Name: userName})

			token := waitForStatusFieldNotEmpty("pocketiduser", userName, userNS,
				".status.oneTimeLoginToken")

			By("confirming email one-time access is off, so the page requires the long code")
			Expect(getAppConfigFieldFromPocketID("emailOneTimeAccessAsUnauthenticatedEnabled")).To(Equal("false"))

			Expect(len(token)).To(BeNumerically(">", shortLoginCodeLength),
				"expected the long link code; a %d-character code means either "+
					"DefaultLoginTokenExpiryMin dropped to Pocket-ID's short-code threshold "+
					"or Pocket-ID raised that threshold past the TTL we request",
				shortLoginCodeLength)
		})

		It("should exchange the one-time access token for a session", func() {
			const userName = "test-login-token-exchange"

			createUserAndWaitReady(UserOptions{Name: userName})

			var token string
			Eventually(func(g Gomega) {
				token = getField("pocketiduser", userName, userNS, ".status.oneTimeLoginToken")
				g.Expect(token).NotTo(BeEmpty())
			}).Should(Succeed())

			By("redeeming the token and verifying the session belongs to that user")
			Expect(pocketIDUsernameForOneTimeToken(token)).To(Equal(userName))
		})
	})

	Context("User Deletion Behavior", func() {
		It("should NOT delete user from Pocket-ID when annotation is missing", func() {
			const userName = "test-delete-no-annotation"

			By("creating a user without the delete annotation")
			createUserAndWaitReady(UserOptions{Name: userName})

			By("getting the userID from status")
			userID := waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")

			By("deleting the PocketIDUser resource")
			deleteObject("pocketiduser", userName, userNS)
			waitForResourceDeleted("pocketiduser", userName, userNS)

			By("verifying user still exists in Pocket-ID")
			Expect(getFromPocketID("/api/admin/users/" + userID)).To(ContainSubstring(userID))
		})

		It("should NOT delete user from Pocket-ID when annotation is set to false", func() {
			const userName = "test-delete-annotation-false"

			By("creating a user with annotation set to false")
			createUserAndWaitReady(UserOptions{
				Name: userName,
				Annotations: map[string]string{
					user.DeleteFromPocketIDAnnotation: "false",
				},
			})

			By("getting the userID from status")
			userID := waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")

			By("deleting the PocketIDUser resource")
			deleteObject("pocketiduser", userName, userNS)
			waitForResourceDeleted("pocketiduser", userName, userNS)

			By("verifying user still exists in Pocket-ID")
			Expect(getFromPocketID("/api/admin/users/" + userID)).To(ContainSubstring(userID))
		})

		It("should delete user from Pocket-ID when annotation is set to true", func() {
			const userName = "test-delete-annotation-true"

			By("creating a user with annotation set to true")
			createUserAndWaitReady(UserOptions{
				Name: userName,
				Annotations: map[string]string{
					user.DeleteFromPocketIDAnnotation: "true",
				},
			})

			By("getting the userID from status")
			userID := waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")

			By("deleting the PocketIDUser resource")
			deleteObject("pocketiduser", userName, userNS)
			waitForResourceDeleted("pocketiduser", userName, userNS)

			By("verifying user no longer exists in Pocket-ID (expect 404)")
			Expect(getStatusFromPocketID("/api/admin/users/"+userID)).To(Equal(http.StatusNotFound),
				"the user should have been deleted from Pocket-ID")
		})

		It("should delete user from Pocket-ID when annotation is added before deletion", func() {
			const userName = "test-delete-add-annotation"

			By("creating a user without annotation")
			createUserAndWaitReady(UserOptions{Name: userName})

			By("getting the userID from status")
			userID := waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")

			By("adding the delete annotation")
			Expect(annotateObject("pocketiduser", userName, userNS,
				user.DeleteFromPocketIDAnnotation+"=true")).To(Succeed())

			By("deleting the PocketIDUser resource")
			deleteObject("pocketiduser", userName, userNS)
			waitForResourceDeleted("pocketiduser", userName, userNS)

			By("verifying user no longer exists in Pocket-ID (expect 404)")
			Expect(getStatusFromPocketID("/api/admin/users/"+userID)).To(Equal(http.StatusNotFound),
				"the user should have been deleted from Pocket-ID")
		})
	})
})
