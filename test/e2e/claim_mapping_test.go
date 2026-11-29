//go:build e2e

package e2e

import (
	"net/url"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

var _ = Describe("PocketIDCustomScope and PocketIDClaimMappingPolicy", Ordered, func() {
	const (
		scopeName  = "claims-orders-scope"
		scopeKey   = "claims:orders"
		policyName = "claims-orders-policy"
		clientName = "claims-orders-client"
		userName   = "claims-orders-user"
	)
	var scopeID, policyID, clientID, userID string

	BeforeAll(func() {
		createUserAndWaitReady(UserOptions{Name: userName, Username: userName, Email: userName + "@example.local"})
		userID = waitForStatusFieldNotEmpty("pocketiduser", userName, userNS, ".status.userID")

		createCustomScopeAndWaitReady(CustomScopeOptions{Name: scopeName, Key: scopeKey, Description: "Read your orders"})
		scopeID = waitForStatusFieldNotEmpty("pocketidcustomscope", scopeName, userNS, ".status.scopeID")

		createClaimMappingPolicyAndWaitReady(ClaimMappingPolicyOptions{
			Name:           policyName,
			InheritBuiltIn: true,
			ClaimMappings: []ClaimMappingOption{
				{ClaimName: "order_tier", SourceType: "static", SourceValue: "gold", Scopes: []string{scopeKey}},
				{ClaimName: "name", SourceType: "static", SourceValue: "Orders User", Scopes: []string{"profile"}},
			},
		})
		policyID = waitForStatusFieldNotEmpty("pocketidclaimmappingpolicy", policyName, userNS, ".status.policyID")

		createOIDCClientAndWaitReady(OIDCClientOptions{Name: clientName, ClaimMappingPolicy: policyName})
		clientID = waitForStatusFieldNotEmpty("pocketidoidcclient", clientName, userNS, ".status.clientID")
	})

	It("should create the custom scope in Pocket-ID", func() {
		body := getFromPocketID("/api/admin/oidc/custom-scopes?search=" + url.QueryEscape(scopeKey))
		Expect(body).To(ContainSubstring(scopeID))
		Expect(body).To(ContainSubstring("Read your orders"))
	})

	It("should assign the policy to the client and release its claims with the custom scope", func() {
		Expect(getFromPocketID("/api/admin/oidc/clients/" + clientID)).To(ContainSubstring(`"claimMappingPolicyId":"` + policyID + `"`))
		Expect(getField("pocketidoidcclient", clientName, userNS, ".status.claimMappingPolicyID")).To(Equal(policyID))

		By("releasing the inherited built-in claims, with the policy's own mapping replacing the built-in name")
		preview := getFromPocketID("/api/admin/oidc/clients/" + clientID + "/preview/" + userID + "?scopes=" + url.QueryEscape("openid email profile "+scopeKey))
		Expect(preview).To(ContainSubstring(`"order_tier":"gold"`))
		Expect(preview).To(ContainSubstring(`"email":"` + userName + `@example.local"`))
		Expect(preview).To(ContainSubstring(`"name":"Orders User"`))
	})

	It("should report KeyConflict on an API whose permission key is a custom scope's", func() {
		const apiName = "claims-conflict-api"
		cleanupDeferred(func() { deleteObject("pocketidapi", apiName, userNS) })

		createAPI(APIOptions{Name: apiName, Permissions: []APIPermissionOption{{Key: scopeKey, Name: "Conflicting"}}})
		waitForConditionReason("pocketidapi", apiName, userNS, "Ready", "KeyConflict")
	})

	It("should report KeyConflict on a custom scope whose key Pocket-ID reserves", func() {
		const reservedName = "claims-reserved-scope"
		cleanupDeferred(func() { deleteObject("pocketidcustomscope", reservedName, userNS) })

		applyYAML(buildCustomScopeYAML(CustomScopeOptions{Name: reservedName, Key: "profile"}))
		waitForConditionReason("pocketidcustomscope", reservedName, userNS, "Ready", "KeyConflict")
	})

	It("should block deleting the policy and scope while they are in use, then delete both", func() {
		const uiPolicyName = "claims-orders-ui-policy"
		uiPolicyID := createClaimMappingPolicyInPocketID(uiPolicyName, scopeKey)

		By("deleting the scope while the policy releases claims with it")
		waitForFinalizer("pocketidcustomscope", scopeName, userNS, "pocketid.internal/claim-mapping-policy-scope-finalizer")
		deleteObject("pocketidcustomscope", scopeName, userNS)
		waitForConditionReason("pocketidcustomscope", scopeName, userNS, "Ready", "DeletionBlocked")

		By("deleting the policy while the client references it")
		waitForFinalizer("pocketidclaimmappingpolicy", policyName, userNS, "pocketid.internal/oidc-client-claim-mapping-policy-finalizer")
		deleteObject("pocketidclaimmappingpolicy", policyName, userNS)
		waitForConditionReason("pocketidclaimmappingpolicy", policyName, userNS, "Ready", "DeletionBlocked")

		By("dropping the reference, which moves the client to the default policy")
		createOIDCClient(OIDCClientOptions{Name: clientName})
		Eventually(func() string {
			return getFromPocketID("/api/admin/oidc/clients/" + clientID)
		}).Should(ContainSubstring(`"claimMappingPolicyId":""`))

		By("waiting for the policy to leave Kubernetes and Pocket-ID")
		waitForResourceDeleted("pocketidclaimmappingpolicy", policyName, userNS)
		Expect(getStatusFromPocketID("/api/admin/oidc/claim-mapping-policies/" + policyID)).To(Equal(404))

		By("reporting the policy made outside the operator that still blocks the scope's deletion")
		Eventually(func(g Gomega) {
			obj, err := getObject("pocketidcustomscope", scopeName, userNS)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(conditionField(obj, "Ready", "reason")).To(Equal("DeletionBlocked"))
			g.Expect(conditionField(obj, "Ready", "message")).To(ContainSubstring(uiPolicyName))
		}).Should(Succeed())

		By("waiting for the scope to leave Kubernetes and Pocket-ID once that policy is gone")
		deleteFromPocketID("/api/admin/oidc/claim-mapping-policies/" + uiPolicyID)
		waitForResourceDeleted("pocketidcustomscope", scopeName, userNS)
		Expect(getFromPocketID("/api/admin/oidc/custom-scopes?search=" + url.QueryEscape(scopeKey))).NotTo(ContainSubstring(scopeID))
	})

	It("should resolve a ref to a Pocket-ID policy by name or ID", func() {
		By("referencing the built-in policy by name")
		createOIDCClient(OIDCClientOptions{Name: clientName, ClaimMappingPolicyName: "Built-in Policy"})
		Eventually(func() string {
			return getFromPocketID("/api/admin/oidc/clients/" + clientID)
		}).Should(ContainSubstring(`"claimMappingPolicyId":"` + pocketid.BuiltInClaimMappingPolicyID + `"`))

		By("referencing a policy ID Pocket-ID doesn't have, which fails the client rather than recreating it")
		createOIDCClient(OIDCClientOptions{Name: clientName, ClaimMappingPolicyID: "11111111-1111-1111-1111-111111111111"})
		Eventually(func(g Gomega) {
			obj, err := getObject("pocketidoidcclient", clientName, userNS)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(conditionField(obj, "Ready", "reason")).To(Equal("ReconcileError"))
			g.Expect(conditionField(obj, "Ready", "message")).To(ContainSubstring("Claim mapping policy not found"))
		}).Should(Succeed())
		Expect(getField("pocketidoidcclient", clientName, userNS, ".status.clientID")).To(Equal(clientID))
	})
})

// Serial because the default policy releases the claims of every client without one.
var _ = Describe("PocketIDClaimMappingPolicy default", Serial, Ordered, func() {
	const first, second = "claims-default-first", "claims-default-second"

	It("should report DefaultConflict on every policy while two set isDefault", func() {
		createClaimMappingPolicy(ClaimMappingPolicyOptions{Name: first, IsDefault: true})
		createClaimMappingPolicy(ClaimMappingPolicyOptions{Name: second, IsDefault: true})
		waitForConditionReason("pocketidclaimmappingpolicy", first, userNS, "Ready", "DefaultConflict")
		waitForConditionReason("pocketidclaimmappingpolicy", second, userNS, "Ready", "DefaultConflict")
	})

	It("should make the remaining policy the default once the conflict is resolved", func() {
		deleteObject("pocketidclaimmappingpolicy", second, userNS)
		waitForResourceDeleted("pocketidclaimmappingpolicy", second, userNS)
		waitForReady("pocketidclaimmappingpolicy", first, userNS)
		waitForStatusField("pocketidclaimmappingpolicy", first, userNS, ".status.isDefault", "true")

		policyID := waitForStatusFieldNotEmpty("pocketidclaimmappingpolicy", first, userNS, ".status.policyID")
		Expect(getFromPocketID("/api/admin/oidc/claim-mapping-policies/" + policyID)).To(ContainSubstring(`"isDefault":true`))
	})

	It("should restore the built-in policy as the default when the default policy is deleted", func() {
		deleteObject("pocketidclaimmappingpolicy", first, userNS)
		waitForResourceDeleted("pocketidclaimmappingpolicy", first, userNS)
		Expect(getFromPocketID("/api/admin/oidc/claim-mapping-policies/" + pocketid.BuiltInClaimMappingPolicyID)).To(ContainSubstring(`"isDefault":true`))
	})
})
