//go:build e2e

package e2e

import (
	"strconv"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	pid "github.com/aclerici38/pocket-id-go-client/v3/client"
	"github.com/oapi-codegen/nullable"
)

// These tests verify that state-diff reconciliation correctly syncs changes to Pocket-ID
// and clears removed fields. They guard the key behaviors introduced in the refactor:
//   - Users: only calls UpdateUser when desired != current (no spurious updates)
//   - UserGroups: only calls the specific field endpoint that changed
//   - Clearing a field (removing users/claims) sends an empty array, not nil

var _ = Describe("User State Sync", func() {
	Context("User field update propagates to Pocket-ID", Ordered, func() {
		const userName = "sync-user-field-update"

		BeforeAll(func() {
			By("creating a user with initial firstName")
			createUserAndWaitReady(UserOptions{
				Name:        userName,
				Username:    "sync-field-update",
				FirstName:   "OriginalFirst",
				LastName:    "Sync",
				Email:       "sync-field@example.local",
				DisplayName: "OriginalFirst Sync",
			})
		})

		It("should reflect firstName change in user-data secret", func() {
			secretName := userName + "-user-data"

			By("verifying initial firstName in user-data secret")
			Expect(secretData(secretName, userNS, "firstName")).To(Equal("OriginalFirst"))

			By("updating the firstName in spec")
			createUser(UserOptions{
				Name:        userName,
				Username:    "sync-field-update",
				FirstName:   "UpdatedFirst",
				LastName:    "Sync",
				Email:       "sync-field@example.local",
				DisplayName: "UpdatedFirst Sync",
			})

			By("verifying the updated firstName appears in the user-data secret")
			Eventually(func(g Gomega) {
				g.Expect(secretData(secretName, userNS, "firstName")).To(Equal("UpdatedFirst"))
			}).Should(Succeed())
		})

		It("should reflect displayName change in user-data secret", func() {
			secretName := userName + "-user-data"

			By("updating the displayName in spec")
			createUser(UserOptions{
				Name:        userName,
				Username:    "sync-field-update",
				FirstName:   "UpdatedFirst",
				LastName:    "Sync",
				Email:       "sync-field@example.local",
				DisplayName: "Totally New Name",
			})

			By("verifying the updated displayName appears in the user-data secret")
			Eventually(func(g Gomega) {
				g.Expect(secretData(secretName, userNS, "displayName")).To(Equal("Totally New Name"))
			}).Should(Succeed())
		})
	})

	Context("User custom claims sync to status", Ordered, func() {
		const userName = "sync-user-claims"

		BeforeAll(func() {
			By("creating a user with a custom claim")
			createUserAndWaitReady(UserOptions{
				Name:         userName,
				Username:     "sync-user-claims",
				Email:        "sync-user-claims@example.local",
				CustomClaims: []CustomClaim{{Key: "department", Value: "engineering"}},
			})
		})

		It("should reflect the claim in status.customClaims", func() {
			Eventually(func(g Gomega) {
				val := getField("pocketiduser", userName, userNS, ".status.customClaims[?(@.key=='department')].value")
				g.Expect(val).To(Equal("engineering"))
			}).Should(Succeed())
		})

		It("should reflect an updated claim value in status.customClaims", func() {
			By("changing the claim value in spec")
			createUser(UserOptions{
				Name:         userName,
				Username:     "sync-user-claims",
				Email:        "sync-user-claims@example.local",
				CustomClaims: []CustomClaim{{Key: "department", Value: "platform"}},
			})

			Eventually(func(g Gomega) {
				val := getField("pocketiduser", userName, userNS, ".status.customClaims[?(@.key=='department')].value")
				g.Expect(val).To(Equal("platform"))
			}).Should(Succeed())
		})

		It("should clear status.customClaims when all claims are removed from spec", func() {
			By("removing all custom claims from the spec")
			createUser(UserOptions{
				Name:     userName,
				Username: "sync-user-claims",
				Email:    "sync-user-claims@example.local",
				// CustomClaims intentionally absent — all claims removed
			})

			Eventually(func(g Gomega) {
				val := getField("pocketiduser", userName, userNS, ".status.customClaims")
				g.Expect(val).To(BeEmpty())
			}).Should(Succeed())

			waitForReady("pocketiduser", userName, userNS)
		})
	})
})

var _ = Describe("UserGroup State Sync", Ordered, func() {
	// Shared user created once for all tests in this Describe.
	const syncTestUser = "sync-group-test-user"

	BeforeAll(func() {
		By("creating a shared user for group membership tests")
		createUserAndWaitReady(UserOptions{
			Name:  syncTestUser,
			Email: "sync-group-user@example.local",
		})
	})

	Context("Dropping spec.users leaves the members alone", func() {
		const groupName = "sync-remove-users-group"

		It("should keep the members when spec.users is removed", func() {
			By("creating a user group with a member")
			createUserGroupAndWaitReady(UserGroupOptions{
				Name:      groupName,
				GroupName: "sync-remove-users",
				UserRefs:  []ResourceRef{{Name: syncTestUser}},
			})
			userID := waitForStatusFieldNotEmpty("pocketiduser", syncTestUser, userNS, ".status.userID")
			groupID := waitForStatusFieldNotEmpty("pocketidusergroup", groupName, userNS, ".status.groupID")
			Eventually(func() string { return getGroupMembersFromPocketID(groupID) }).Should(Equal(userID))

			By("removing spec.users")
			createUserGroup(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-remove-users",
				FriendlyName: "Sync Remove Users Updated",
			})
			waitForStatusField("pocketidusergroup", groupName, userNS, ".status.friendlyName", "Sync Remove Users Updated")
			waitForReady("pocketidusergroup", groupName, userNS)

			Expect(getGroupMembersFromPocketID(groupID)).To(Equal(userID))
		})
	})

	Context("Custom claims removal clears status.customClaims", func() {
		const groupName = "sync-remove-claims-group"

		It("should clear customClaims in status when all claims are removed from spec", func() {
			By("creating a user group with a custom claim")
			createUserGroupAndWaitReady(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-remove-claims",
				CustomClaims: []CustomClaim{{Key: "env", Value: "staging"}},
			})

			By("verifying the claim appears in status.customClaims")
			Eventually(func(g Gomega) {
				val := getField("pocketidusergroup", groupName, userNS, ".status.customClaims[?(@.key=='env')].value")
				g.Expect(val).To(Equal("staging"))
			}).Should(Succeed())

			By("removing all custom claims from the spec")
			createUserGroup(UserGroupOptions{
				Name:      groupName,
				GroupName: "sync-remove-claims",
				// CustomClaims intentionally absent — all claims removed
			})

			By("verifying status.customClaims becomes empty")
			Eventually(func(g Gomega) {
				val := getField("pocketidusergroup", groupName, userNS, ".status.customClaims")
				g.Expect(val).To(BeEmpty())
			}).Should(Succeed())

			waitForReady("pocketidusergroup", groupName, userNS)
		})
	})

	Context("Group name and friendlyName update syncs to status", func() {
		const groupName = "sync-rename-group"

		It("should reflect updated name and friendlyName in status", func() {
			By("creating a user group with original name")
			createUserGroupAndWaitReady(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-original-name",
				FriendlyName: "Original Friendly",
			})

			By("verifying initial name in status")
			waitForStatusField("pocketidusergroup", groupName, userNS, ".status.name", "sync-original-name")

			By("updating the group name and friendlyName in spec")
			createUserGroup(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-updated-name",
				FriendlyName: "Updated Friendly",
			})

			By("verifying status reflects the updated name")
			Eventually(func(g Gomega) {
				name := getField("pocketidusergroup", groupName, userNS, ".status.name")
				g.Expect(name).To(Equal("sync-updated-name"))
				friendly := getField("pocketidusergroup", groupName, userNS, ".status.friendlyName")
				g.Expect(friendly).To(Equal("Updated Friendly"))
			}).Should(Succeed())

			waitForReady("pocketidusergroup", groupName, userNS)
		})
	})

	Context("Name-only update does not disrupt existing users or claims", func() {
		const groupName = "sync-name-only-group"

		It("should preserve users and claims when only the name changes", func() {
			By("creating a user group with a user and a claim")
			createUserGroupAndWaitReady(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-name-only-orig",
				FriendlyName: "Name Only Orig",
				CustomClaims: []CustomClaim{{Key: "tier", Value: "gold"}},
				UserRefs:     []ResourceRef{{Name: syncTestUser}},
			})

			userID := waitForStatusFieldNotEmpty("pocketiduser", syncTestUser, userNS, ".status.userID")

			By("verifying initial user and claim are present")
			Eventually(func(g Gomega) {
				groupID := getField("pocketidusergroup", groupName, userNS, ".status.groupID")
				g.Expect(getGroupMembersFromPocketID(groupID)).To(ContainSubstring(userID))
				val := getField("pocketidusergroup", groupName, userNS, ".status.customClaims[?(@.key=='tier')].value")
				g.Expect(val).To(Equal("gold"))
			}).Should(Succeed())

			By("updating only the name (preserving users and claims in spec)")
			createUserGroup(UserGroupOptions{
				Name:         groupName,
				GroupName:    "sync-name-only-new",
				FriendlyName: "Name Only New",
				CustomClaims: []CustomClaim{{Key: "tier", Value: "gold"}},
				UserRefs:     []ResourceRef{{Name: syncTestUser}},
			})

			By("verifying the name updated in status")
			Eventually(func(g Gomega) {
				name := getField("pocketidusergroup", groupName, userNS, ".status.name")
				g.Expect(name).To(Equal("sync-name-only-new"))
			}).Should(Succeed())

			By("verifying users and claims are still present")
			Eventually(func(g Gomega) {
				groupID := getField("pocketidusergroup", groupName, userNS, ".status.groupID")
				g.Expect(getGroupMembersFromPocketID(groupID)).To(ContainSubstring(userID))
				val := getField("pocketidusergroup", groupName, userNS, ".status.customClaims[?(@.key=='tier')].value")
				g.Expect(val).To(Equal("gold"))
			}).Should(Succeed())

			waitForReady("pocketidusergroup", groupName, userNS)
		})
	})
})

var _ = Describe("EmailVerified Ownership", Ordered, func() {
	// Verifies that the operator never resets a user's emailVerified status in Pocket-ID while
	// spec.emailVerified is unset, and keeps it in sync once set. A user created directly via the
	// Pocket-ID API with emailVerified=true is adopted by a CR, and after multiple reconcile
	// cycles the flag must remain true.

	const (
		crName   = "sync-email-verified"
		username = "sync-email-verified-user"
	)

	BeforeAll(func() {
		By("creating a user directly in Pocket-ID with emailVerified=true")
		createUserInPocketIDWithVerifiedEmail(username, "sync-verified@example.local")
	})

	It("should adopt the pre-existing user and reflect emailVerified=true in status", func() {
		By("creating a PocketIDUser CR whose username matches the pre-existing user")
		createUserAndWaitReady(UserOptions{
			Name:      crName,
			Username:  username,
			FirstName: "Verified",
			LastName:  "User",
			Email:     "sync-verified@example.local",
		})

		By("verifying status.emailVerified is true after adoption")
		waitForStatusField("pocketiduser", crName, userNS, ".status.emailVerified", "true")
	})

	It("should preserve emailVerified=true across multiple reconcile cycles", func() {
		By("waiting for at least 2 reconcile cycles at RESYNC_INTERVAL=5s")
		time.Sleep(15 * time.Second)

		By("verifying status.emailVerified is still true")
		Expect(getField("pocketiduser", crName, userNS, ".status.emailVerified")).To(Equal("true"))

		By("verifying Pocket-ID still has emailVerified=true for the user")
		userID := getField("pocketiduser", crName, userNS, ".status.userID")
		Expect(getUserEmailVerified(userID)).To(Equal("true"))
	})

	It("should set emailVerified in Pocket-ID once the spec sets it", func() {
		Expect(patchObject("pocketiduser", crName, userNS, `{"spec":{"emailVerified":false}}`)).To(Succeed())

		userID := getField("pocketiduser", crName, userNS, ".status.userID")
		Eventually(getUserEmailVerified).WithArguments(userID).Should(Equal("false"))
	})

	cleanupAfterAll(func() {
		deleteObject("pocketiduser", crName, userNS)
		waitForResourceDeleted("pocketiduser", crName, userNS)
		deleteObject("pod", "create-verified-user", userNS)
		deleteObject("pod", "check-email-verified", userNS)
	})
})

// Serial because every user created without spec.emailVerified starts with the instance's setting.
var _ = Describe("EmailVerified Default", Serial, Ordered, func() {
	const crName = "email-verified-default"

	BeforeAll(func() {
		setEmailsVerified("true")
		DeferCleanup(setEmailsVerified, "false")
	})

	It("should create a user without spec.emailVerified as the instance's emailsVerified", func() {
		createUserAndWaitReady(UserOptions{Name: crName, Email: "email-verified-default@example.local"})

		waitForStatusField("pocketiduser", crName, userNS, ".status.emailVerified", "true")
		userID := getField("pocketiduser", crName, userNS, ".status.userID")
		Expect(getUserEmailVerified(userID)).To(Equal("true"))
	})

	cleanupAfterAll(func() {
		deleteObject("pocketiduser", crName, userNS)
		waitForResourceDeleted("pocketiduser", crName, userNS)
	})
})

// --- User API Helpers ---

// setEmailsVerified sets the shared instance's emailsVerified setting.
func setEmailsVerified(value string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	err := pid.Check(pocketID.PatchApplicationConfigurations(ctx, pid.PatchApplicationConfigurationsJSONRequestBody{EmailsVerified: &value}))
	Expect(err).NotTo(HaveOccurred(), "setting emailsVerified to %s", value)
}

// createUserInPocketIDWithVerifiedEmail creates a user out-of-band whose email is already
// verified, so the operator's handling of an externally verified address can be observed.
func createUserInPocketIDWithVerifiedEmail(username, email string) {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	err := pid.Check(pocketID.CreateUser(ctx, pid.UserCreateDto{
		Username:      username,
		FirstName:     &username,
		DisplayName:   &username,
		Email:         nullable.NewNullableWithValue(email),
		EmailVerified: new(true),
	}))
	Expect(err).NotTo(HaveOccurred(), "creating verified user %q", username)
}

// getUserEmailVerified reports whether Pocket-ID considers the user's email verified,
// as "true" or "false" so callers can compare against the CR's string status field.
func getUserEmailVerified(userID string) string {
	GinkgoHelper()
	ctx, cancel := testCtx()
	defer cancel()

	user, err := pid.Decode[pid.UserDto](pocketID.GetUserByID(ctx, userID))
	Expect(err).NotTo(HaveOccurred(), "reading user %s", userID)
	return strconv.FormatBool(user.EmailVerified)
}
