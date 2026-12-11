# Upgrading to v1

Version v1.0.0 adds support for [Pocket-ID v3](https://github.com/pocket-id/pocket-id/releases/tag/v3.0.0) and includes many breaking changes to properly support the new Pocket-ID version and remove lots of deprecated fields and past mistakes in the operator.

## New features

- [PocketIDCustomScope](pocketidcustomscope.md) and [PocketIDClaimMappingPolicy](pocketidclaimmappingpolicy.md): new CRDs for custom OIDC scopes and the claims each client receives. ([#869](https://github.com/aclerici38/pocket-id-operator/pull/869))
- [High availability](pocketidinstance.md#high-availability): run Pocket-ID with multiple replicas. ([#866](https://github.com/aclerici38/pocket-id-operator/pull/866))
- [Client credentials](pocketidinstance.md#client-credentials): authenticate to an external instance with an OIDC client instead of an API key. ([#864](https://github.com/aclerici38/pocket-id-operator/pull/864))

## Breaking changes

### Configuration changes

#### General

- Pocket-ID v3 is required. If managing the version separately (`spec.image`, external instance) ensure Pocket-ID is running v3.
- Deprecated fields removed. ([#856](https://github.com/aclerici38/pocket-id-operator/pull/856))

    | Removed | Replacement |
    | --- | --- |
    | PocketIDInstance `spec.emailNotifications.loginNotification` | None, see [PocketIDInstance](#pocketidinstance) |
    | PocketIDInstance `spec.emailNotifications.verification` | `spec.emailNotifications.verificationMode` |
    | PocketIDInstance `spec.hostUsers` | `spec.podTemplate.hostUsers` |
    | PocketIDOIDCClient `spec.logoUrl` | `spec.logo.logoUrl` |
    | PocketIDOIDCClient `spec.darkLogoUrl` | `spec.logo.darkLogoUrl` |

#### Helm chart

- Deprecated operator chart values removed. An upgrade fails if they are set. `instance.enabled: false` is still accepted for those who disabled the chart-managed instance, though it is no longer needed. ([#868](https://github.com/aclerici38/pocket-id-operator/pull/868))

    | Removed | Replacement |
    | --- | --- |
    | `instance` | `pocket-id-instance.instance` |
    | `users` | `pocket-id-instance.users` |
    | `userGroups` | `pocket-id-instance.userGroups` |

#### PocketIDInstance

- `spec.ui.accentColor` and `spec.ui.disableAnimations` removed; use `spec.ui.appearance`. ([#855](https://github.com/aclerici38/pocket-id-operator/pull/855))
- `spec.localIPv6Ranges` is a list of CIDRs instead of a comma-separated string. ([#872](https://github.com/aclerici38/pocket-id-operator/pull/872))
- `spec.userManagement.signupDefaultCustomClaims` is a list of `key`/`value` claims instead of a JSON string. ([#872](https://github.com/aclerici38/pocket-id-operator/pull/872))
- `spec.emailNotifications.loginNotificationMode`, `oneTimeAccessAsAdmin` and `apiKeyExpiration` removed with no replacement; they are per-user preferences in Pocket-ID v3. ([#955](https://github.com/aclerici38/pocket-id-operator/pull/955))
- `spec.emailNotifications.oneTimeAccessAsUnauthenticated` replaced by `loginCodes` (`disabled`, `enabled`, `optIn`) and `loginCodesForAdmins`. ([#986](https://github.com/aclerici38/pocket-id-operator/pull/986))

#### PocketIDUser

- API keys require `spec.apiKeys[].scopes`. ([#761](https://github.com/aclerici38/pocket-id-operator/pull/761))
- `spec.apiKeys[].secretRef` removed. ([#761](https://github.com/aclerici38/pocket-id-operator/pull/761))

#### PocketIDOIDCClient

- `spec.description` renamed to `spec.notes`; max length raised to 5000. ([#850](https://github.com/aclerici38/pocket-id-operator/pull/850))

### Behavior changes

#### PocketIDInstance

- The operator no longer sets `UI_CONFIG_DISABLED=true` automatically. Set `spec.uiConfigDisabled: true` to keep the old behavior. ([#821](https://github.com/aclerici38/pocket-id-operator/pull/821))

#### PocketIDUser

- `spec.email` no longer defaults to `<username>@placeholder.local`. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))

#### PocketIDUserGroup

- When `spec.users` is set, members added outside the operator are removed. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))

#### PocketIDOIDCClient

- API access granted outside the operator is revoked. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))
- Unset callback URLs clear any set outside the operator. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))
- Unset `spec.scim.tokenSecretRef` clears any SCIM token set outside the operator. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))

### Metrics

<details>
<summary>Metric changes</summary>

- The `operation` label on `pocketid_operator_pocketid_api_*` uses Pocket-ID's operation names. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))
- `pocketid_operator_resource_operations_total{operation="updated"}` is no longer emitted. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))

</details>

### Status changes

<details>
<summary>Removed status fields</summary>

**PocketIDUser**

- `status.apiKeys[].secretKey` removed; the token is always stored under `token` in the Secret named by `status.apiKeys[].secretName`. ([#761](https://github.com/aclerici38/pocket-id-operator/pull/761))

**PocketIDUserGroup**

- `status.managedUserIDs` removed. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))

**PocketIDOIDCClient**

- `status.managedAPIs` and `status.managedAPIPermissionIDs` removed. ([#817](https://github.com/aclerici38/pocket-id-operator/pull/817))
- `status.createdAt` removed. ([#900](https://github.com/aclerici38/pocket-id-operator/pull/900))

</details>
