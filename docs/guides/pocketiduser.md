# PocketIDUser

A `PocketIDUser` manages a user in Pocket-ID, including their profile, admin status, custom claims, and optionally API keys stored in Kubernetes Secrets.

Like the other custom resources, the operator continuously reconciles the user in Pocket-ID to match the custom resource, so edits made in the UI to managed fields are overwritten on the next reconcile. A user deleted in Pocket-ID is recreated.

For full documentation on each field in this CRD see [the API reference](../reference/pocketiduser.md). For common configurations see [the examples](../examples/pocketiduser.md).

## Minimal Example

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDUser
metadata:
  name: jsmith
  namespace: pocket-id
spec:
  email:
    value: "jsmith@example.com"
```

## Profile

`username`, `firstName`, `lastName`, `email`, and `displayName` each take either a plain `value` or a `valueFrom` with the `name` and `key` of a Secret entry. Alternatively, `spec.userInfoSecretRef` names a single Secret holding any of the keys `username`, `firstName`, `lastName`, `email`, and `displayName`. A field set directly on the spec takes precedence over the same key in that Secret, and missing keys are ignored. See examples for a [full profile](../examples/pocketiduser.md#full-profile) and [profiles from a Secret](../examples/pocketiduser.md#profile-from-a-secret).

Unset fields fall back to defaults, since Pocket-ID requires some of them:

| Field | Default |
| --- | --- |
| `username` | `metadata.name` |
| `firstName` | The username |
| `displayName` | `<firstName> <lastName>` |

`email` has no default. Pocket-ID rejects a user without one unless the instance sets `spec.userManagement.requireUserEmail: false`, and the error shows on the user's `Ready` condition.

`spec.emailVerified` is kept in sync with Pocket-ID once set. Left unset, a new user starts with the instance's `emailsVerified` setting, and the operator never changes it afterwards.

The operator writes the profile as stored in Pocket-ID to a Secret named `<user>-user-data`, with the same five keys. Its name is recorded in `status.userInfoSecretName`. If a Secret with that name already exists and the operator didn't create it for this user, the operator leaves it unchanged and sets `Ready` to `False` with reason `SecretConflict`.

## Adopting Existing Users

When a `PocketIDUser` is created, the operator looks for an existing user in Pocket-ID before creating one: by `spec.userID` if set, otherwise by username, then by email. A match is adopted in place, so the user keeps their passkeys, audit logs, and group memberships. Make sure the spec matches the existing user before applying it, since the operator overwrites the profile on the next reconcile.

## Declarative User ID

By default Pocket-ID assigns the user ID. Set `spec.userID` to pin it instead, which keeps the `sub` claim stable across rebuilds of an instance. Pocket-ID only accepts a lowercase UUID. If a user with that ID already exists it is adopted rather than recreated, so the field is also a way to bind a resource to a user created elsewhere. See [example](../examples/pocketiduser.md#declarative-user-id).

`spec.userID` is immutable: it cannot be changed, added, or removed after the resource is created. To move a user to a different ID, delete the resource and create it again.

## Logging In

The operator can generate a one-time login code for a user, valid for 60 minutes:

- **On creation:** set `spec.loginCodeOnCreate: true`. Only a user the operator creates in Pocket-ID gets a code, not an [adopted](#adopting-existing-users) one.
- **At any time:** set the [`pocketid.internal/generate-login-code: "true"`](annotations.md#pocketiduser) annotation. It replaces any code already in the Secret, but the replaced code still works until its own 60 minutes are up. See [example](../examples/pocketiduser.md#generate-a-login-code).

The code is written to a Secret named `<user>-login-code`, with these keys:

- `code`: the login code.
- `url`: a link that signs the user in with the code, built from the instance's `spec.appUrl` (or `spec.external.url` for an external instance). Left out if the instance sets no `spec.appUrl`.

`status.loginCode` holds the Secret's name and when the code expires. Once it does, the operator deletes the Secret and clears the status, whether or not the code was used. Deleting the Secret earlier clears the status too.

If a code can't be generated, the user reports `Ready=False` with reason `LoginCodeError` and the operator retries.

## Custom Claims

`spec.customClaims` attaches claims to the user directly. They are added to the claims the user inherits from their [groups](pocketidusergroup.md), and the user's claim wins when the same key appears in both. See [example](../examples/pocketiduser.md#custom-claims).

## API Keys

Each entry in `spec.apiKeys` creates an API key for the user in Pocket-ID and writes its token to a Secret named `<user>-<key>-key` under the key `token`. `expiresAt` defaults to one year after creation. `status.apiKeys` records each key's ID, timestamps, and the Secret holding its token. See [example](../examples/pocketiduser.md#api-keys).

During key issuance, a status entry without an ID records the pending request. Once issued, the token Secret carries its remote ID in the `pocketid.internal/api-key-id` annotation.

`scopes` is required and is passed to Pocket-ID as-is. The operator doesn't define or check scope names. Pocket-ID decides which scopes exist and which a key may hold, and its [scope catalog](https://github.com/pocket-id/pocket-id/blob/main/backend/internal/authz/scope.go) is the list to choose from. In short, `account:*` scopes cover the user's own account and are held by every user, and the remaining scopes, such as `users:read`, are admin-only. Session-only scopes such as `account:api-keys:create` can never be granted to a key.

- If Pocket-ID refuses a scope, because it's unknown, session-only, or one the user doesn't hold, the key isn't created or changed and the user reports `Ready=False` with reason `APIKeyError` until the entry is fixed.
- Pocket-ID checks a key's scopes against its owner's current role on every request. Setting `admin: false` immediately stops the user's keys from using admin scopes, without changing the keys themselves.
- Changing `description` or `scopes` updates the key in place, keeping its token. Changing an explicit `expiresAt` renews the key, which replaces the token in its Secret and revokes the old one immediately. If you omit `expiresAt`, the key expires a year after creation.
- Deleting the managed token Secret or emptying its token renews the same API key and preserves its expiry unless you also change `expiresAt` to a new date. Consumers must reload the replacement token.
- Keys can only be managed in a session as their owner. Pocket-ID rate-limits starting sessions per client IP, and may email the user about each one as a new sign-in from `Pocket ID Operator - API key sync`. So the operator only starts one after the `PocketIDUser` spec changes, after a reconcile fails, when a managed token is missing, or when it starts and Pocket-ID rejects a stored token that hasn't expired. While Pocket-ID is throttling the operator, the user reports `Ready=False` with reason `RateLimited` and retries after the delay Pocket-ID asks for. A key deleted outside the operator, e.g. in the Pocket-ID UI, is recreated then with a new token, and a key edited outside the operator is reverted at its next session. To replace a key yourself, remove the entry and add it again.
- Removing an entry, or deleting the `PocketIDUser`, deletes the key from Pocket-ID along with its Secret. Keys created outside the operator are left alone.
- While `spec.disabled` is `true`, Pocket-ID won't let the operator start a session for the user, so changes to `spec.apiKeys` wait until the user is enabled again. Deleting a disabled user's `PocketIDUser` leaves its keys in Pocket-ID.

## Deletion

By default, deleting a `PocketIDUser` does **not** delete the user from Pocket-ID, so an accidental deletion of the resource doesn't force the user to re-register their passkeys. To delete the user from Pocket-ID along with the resource, set the [`pocketid.internal/delete-from-pocket-id: "true"`](annotations.md#pocketiduser) annotation. See [example](../examples/pocketiduser.md#delete-from-pocket-id-with-the-resource).

Either way, the Secrets the operator created for the user, holding API key tokens, `<user>-user-data` and any `<user>-login-code`, are removed with the resource. Secrets it didn't create are left alone. Deletion is blocked while a [`PocketIDUserGroup`](pocketidusergroup.md) still references the user in `spec.users.userRefs`.
