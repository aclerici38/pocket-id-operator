# PocketIDClaimMappingPolicy

A `PocketIDClaimMappingPolicy` manages a claim mapping policy in Pocket-ID: the claims released in a client's ID tokens, access tokens and userinfo, and the scopes that release each of them. A client uses the policy its [`spec.claimMappingPolicyRef`](pocketidoidcclient.md#claim-mapping-policy) selects, or the instance's default policy.

Like the other custom resources, the operator owns the policy and its full list of mappings: UI edits are overwritten on the next reconcile. An existing policy with the same name is adopted. Pocket-ID doesn't require unique names, so a name several policies share is an error instead.

## Example

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDClaimMappingPolicy
metadata:
  name: orders
  namespace: pocket-id
spec:
  inheritBuiltIn: true
  claimMappings:
    - claimName: order_limit
      sourceType: custom_claim
      sourceValue: order_limit
      scopes: [read:orders]
      accessToken: true
```

Each mapping takes its value from a `user_field` (`id`, `email`, `email_verified`, `first_name`, `last_name`, `display_name`, `full_name`, `username`, `locale`, `picture`, `groups`), a `custom_claim` (`*` passes every custom claim through), or a `static` value. It's released when the client requests any of its `scopes`, which are built-in scopes or the keys of [custom scopes](pocketidcustomscope.md), in the tokens it targets.

See [the claim mapping policy reference](../reference/pocketidclaimmappingpolicy.md) for full documentation on each available field. For common configurations see [the examples](../examples/pocketidclaimmappingpolicy.md).

## Built-in Claims

The built-in policy holds Pocket-ID's standard claims, and a policy replaces it entirely for its clients. With `spec.inheritBuiltIn: true`, the operator writes the built-in mappings into the policy alongside `spec.claimMappings`, so a client keeps the standard claims and gets the policy's own. A mapping in `spec.claimMappings` replaces the built-in mapping with the same `claimName`. The built-in mappings are re-read on every reconcile, so the policy follows changes to them in Pocket-ID upgrades. See examples for [adding a claim](../examples/pocketidclaimmappingpolicy.md#standard-claims-plus-one-more) and [replacing a built-in one](../examples/pocketidclaimmappingpolicy.md#replace-a-built-in-claim).

## Default Policy

`spec.isDefault: true` makes the policy the default for every client without one of its own. At most one policy per instance may set it: when two do, both report `Ready=False` with reason `DefaultConflict`, and neither is written until one is unset. A policy that doesn't set it removes the flag from itself, and when no policy is the default, the built-in policy is. See [example](../examples/pocketidclaimmappingpolicy.md#instance-default-policy).

## Deletion

Deleting a policy is blocked while a `PocketIDOIDCClient` references it, since Pocket-ID would otherwise move those clients to the default policy.
