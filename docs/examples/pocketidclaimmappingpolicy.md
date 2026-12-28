# PocketIDClaimMappingPolicy Examples

Common `PocketIDClaimMappingPolicy` configurations. For how each feature behaves see [the PocketIDClaimMappingPolicy guide](../guides/pocketidclaimmappingpolicy.md), and for every field see [the API reference](../reference/pocketidclaimmappingpolicy.md).

## Standard Claims Plus One More

An app that reads the user's groups from a `roles` claim keeps every standard claim and gets `roles` as well.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: roles
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: roles
      sourceType: user_field
      sourceValue: groups
      scopes: [groups]
      idToken: true
      userInfo: true
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: wiki
  namespace: pocket-id
spec:
  callbackUrls:
    - https://wiki.example.com/oauth/callback
  allowedUserGroups:
    - all: true
  claimMappingPolicyRef:
    name: roles
```

## Replace a Built-in Claim

A mapping with the same `claimName` as a built-in one replaces it, here for an app that signs users in by `preferred_username` but should match them by email.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: username-is-email
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: preferred_username
      sourceType: user_field
      sourceValue: email
      scopes: [profile]
      idToken: true
      userInfo: true
```

## Claims in Access Tokens for an API

A resource server that authorizes requests from the access token needs the claims there too. This policy adds the access token to the built-in `groups` and `email` mappings, and the client is granted the [`PocketIDAPI`](../guides/pocketidapi.md) it calls.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: orders-frontend
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: groups
      sourceType: user_field
      sourceValue: groups
      scopes: [groups]
      accessToken: true
      idToken: true
      userInfo: true
    - claimName: email
      sourceType: user_field
      sourceValue: email
      scopes: [email]
      accessToken: true
      idToken: true
      userInfo: true
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: orders-frontend
  namespace: pocket-id
spec:
  isPublic: true
  pkceEnabled: true
  callbackUrls:
    - https://orders.example.com/callback
  allowedUserGroups:
    - all: true
  claimMappingPolicyRef:
    name: orders-frontend
  apiAccess:
    - apiRef:
        name: orders-api
      delegatedPermissions:
        - read:orders
```

## Claims From Group Custom Claims

A custom claim set on a [`PocketIDUserGroup`](../guides/pocketidusergroup.md) reaches its members' tokens through a `custom_claim` mapping.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDUserGroup
metadata:
  name: acme-staff
  namespace: pocket-id
spec:
  friendlyName: Acme Staff
  customClaims:
    - key: tenant
      value: acme
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: tenant
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: tenant
      sourceType: custom_claim
      sourceValue: tenant
      scopes: [profile]
      accessToken: true
      idToken: true
      userInfo: true
```

## Minimal Claims

Without `inheritBuiltIn`, a policy releases only its own mappings, here just the email address for a third-party app.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: email-only
  namespace: pocket-id
spec:
  claimMappings:
    - claimName: email
      sourceType: user_field
      sourceValue: email
      scopes: [email]
      idToken: true
      userInfo: true
    - claimName: email_verified
      sourceType: user_field
      sourceValue: email_verified
      scopes: [email]
      idToken: true
      userInfo: true
```

## Instance Default Policy

`isDefault` applies the policy to every client without a `claimMappingPolicyRef`, including clients the operator doesn't manage.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: default
  namespace: pocket-id
spec:
  isDefault: true
  inheritBuiltIn: true
  claimMappings:
    - claimName: environment
      sourceType: static
      sourceValue: production
      scopes: [openid]
      idToken: true
```

## Selecting a Policy From a Client

### Policy in Another Namespace

```yaml
spec:
  claimMappingPolicyRef:
    name: roles
    namespace: pocket-id
```

### Built-in Policy

Pins the client to Pocket-ID's standard claims while another policy is the default.

```yaml
spec:
  claimMappingPolicyRef:
    policyName: Built-in Policy
```

### Policy Managed Outside This Cluster

```yaml
spec:
  claimMappingPolicyRef:
    policyName: Shared Policy
```

```yaml
spec:
  claimMappingPolicyRef:
    policyID: 2f9c3a1e-7b4d-4e8a-9c61-0d5e8f7a2b13
```
