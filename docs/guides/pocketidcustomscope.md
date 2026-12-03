# PocketIDCustomScope

A `PocketIDCustomScope` manages a custom OIDC scope in Pocket-ID. Clients request it like a built-in scope (`profile`, `email`, ...), and a [`PocketIDClaimMappingPolicy`](pocketidclaimmappingpolicy.md) releases claims with it. A client may only request a custom scope its policy releases at least one claim with.

Like the other custom resources, the operator owns the scope: UI edits are overwritten on the next reconcile. An existing scope with the same `key` is adopted.

## Example

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDCustomScope
metadata:
  name: read-orders
  namespace: pocket-id
spec:
  key: read:orders
  name: Read orders
  description: Read your order history
```

`spec.key` is immutable. `spec.name` defaults to `metadata.name`, and `spec.description` and `spec.icon` are shown on the consent screen.

See [the custom scope reference](../reference/pocketidcustomscope.md) for full documentation on each available field. For common configurations see [the examples](../examples/pocketidcustomscope.md).

## Key Conflicts

A custom scope's key may not be a scope Pocket-ID reserves or the key of any [API permission](pocketidapi.md), since a request for it would then mean two things. Pocket-ID rejects whichever of the two is written second, and that resource reports `Ready=False` with reason `KeyConflict` until one of the keys is renamed.

## Deletion

Deleting a scope is blocked while a `PocketIDClaimMappingPolicy` releases claims with it. Pocket-ID also refuses to delete a scope a policy made in the UI still uses. The scope then reports reason `DeletionBlocked` with Pocket-ID's message naming that policy, and the operator retries until the policy stops using it.
