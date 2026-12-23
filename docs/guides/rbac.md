# RBAC

By default the operator has all of the access it needs for every feature. If you don't use some of them, they can be disabled to reduce the access the operator has to your cluster.

## Disabling Features

Set any of the following to `false` in the Helm values:

| Value | Access removed | What you can't use |
| --- | --- | --- |
| `features.workloads.enabled` | Deployments, StatefulSets, Services, Pods, PersistentVolumeClaims, HTTPRoutes, PodDisruptionBudgets | Any instance that isn't [external](pocketidinstance.md#external-instance) |
| `features.workloads.persistentVolumeClaims` | PersistentVolumeClaims | PVCs created by the operator. An `existingClaim` or a StatefulSet still works |
| `features.workloads.httpRoutes` | HTTPRoutes | `spec.route` |
| `features.workloads.podDisruptionBudgets` | PodDisruptionBudgets | `spec.podDisruptionBudget` |
| `features.secretsCreate` | Secrets, except for `get` | Secrets created by the operator. See [Read-Only Secrets](#read-only-secrets) |
| `features.configMapRefs` | ConfigMaps | ConfigMaps for federated identity public keys |

If a custom resource needs a disabled feature it won't be `Ready`, and its status will say why.

Disabling a feature doesn't delete anything the operator already created. Those objects are deleted along with their custom resource.

## External Instances Only

If you only use [external instances](pocketidinstance.md#external-instance), the operator doesn't need access to deploy anything:

```yaml
features:
  workloads:
    enabled: false
```

### Read-Only Secrets

If you also don't want the operator to create Secrets, set `features.secretsCreate` to `false`. This has a few limitations:

- `PocketIDOIDCClient`: `spec.secret.enabled` must be `false`, otherwise the client reports `SecretsCreateDisabled`. To use a client secret, create it yourself and set `spec.clientSecretRef`.
- `PocketIDUser`: the `<user>-user-data` Secret isn't created, and `spec.apiKeys` and login codes can't be used.

The operator can still read every Secret in the cluster. To only allow the ones your custom resources use, list their names in `rbac.secretNames`. Each name is allowed in every namespace.

```yaml
features:
  workloads:
    enabled: false
  secretsCreate: false
rbac:
  secretNames: ["pocket-id-admin-token"]
```

## Using Your Own RBAC

To create the roles and bindings yourself, set `rbac.create` to `false`. This includes the ones for leader election. To use an existing ServiceAccount, set `serviceAccount.create` to `false` and `serviceAccount.name` to its name.

See [`config/rbac/role.yaml`](https://github.com/aclerici38/pocket-id-operator/blob/main/config/rbac/role.yaml) for the role each feature needs. If you leave one out, disable its feature too, otherwise the operator may not start.

## Kustomize

If you only use external instances, add the `config/components/external-only` component to your overlay.

To disable any other feature, remove its ClusterRole and ClusterRoleBinding and add its argument to the operator:

- `--enable-workloads=false` (also disables the next three)
- `--enable-persistent-volume-claims=false`
- `--enable-http-routes=false`
- `--enable-pod-disruption-budgets=false`
- `--enable-secrets-create=false` (requires `--enable-workloads=false`)

ConfigMaps don't have an argument, so only the ClusterRole and ClusterRoleBinding need to be removed.
