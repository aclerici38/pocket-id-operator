# PocketIDCustomScope Examples

Common `PocketIDCustomScope` configurations. For how each feature behaves see [the PocketIDCustomScope guide](../guides/pocketidcustomscope.md), and for every field see [the API reference](../reference/pocketidcustomscope.md).

## Consent-Gated Claims

A custom scope groups claims a client only receives when it requests the scope, and the user consents to it. The scope, the policy that releases claims with it, and the client that uses the policy work together. The app then requests e.g. `openid profile billing`.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDCustomScope
metadata:
  name: billing
  namespace: pocket-id
spec:
  key: billing
  name: Billing
  description: See your plan and billing details
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: billing-portal
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: plan
      sourceType: custom_claim
      sourceValue: plan
      scopes: [billing]
      idToken: true
      userInfo: true
    - claimName: billing_account
      sourceType: custom_claim
      sourceValue: billing_account
      scopes: [billing]
      idToken: true
      userInfo: true
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: billing-portal
  namespace: pocket-id
spec:
  callbackUrls:
    - https://billing.example.com/auth/callback
  allowedUserGroups:
    - all: true
  claimMappingPolicyRef:
    name: billing-portal
```

## One Claim, Several Scopes

A mapping is released when the client requests any of its `scopes`, so one claim can serve clients that request different scopes.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDCustomScope
metadata:
  name: read-orders
  namespace: pocket-id
spec:
  key: read:orders
  name: Read orders
  description: See your order history
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDCustomScope
metadata:
  name: manage-orders
  namespace: pocket-id
spec:
  key: manage:orders
  name: Manage orders
  description: See and change your orders
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: orders
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: customer_id
      sourceType: custom_claim
      sourceValue: customer_id
      scopes: [read:orders, manage:orders]
      accessToken: true
      idToken: true
```

## With the pocket-id-instance Chart

The [pocket-id-instance chart](https://github.com/aclerici38/pocket-id-operator/tree/main/charts/pocket-id-instance) renders each kind from its values list.

```yaml
customScopes:
  - name: billing
    spec:
      key: billing
      name: Billing
      description: See your plan and billing details

claimMappingPolicies:
  - name: billing-portal
    spec:
      inheritBuiltIn: true
      claimMappings:
        - claimName: plan
          sourceType: custom_claim
          sourceValue: plan
          scopes: [billing]
          idToken: true
          userInfo: true

oidcClients:
  - name: billing-portal
    spec:
      callbackUrls:
        - https://billing.example.com/auth/callback
      allowedUserGroups:
        - all: true
      claimMappingPolicyRef:
        name: billing-portal
```
