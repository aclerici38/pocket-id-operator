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

If a custom resource needs a disabled feature it won't be `Ready`, and its status will say why. The exception is the Secrets created by default for OIDC clients and users, which are skipped. See [Read-Only Secrets](#read-only-secrets).

Disabling a feature doesn't delete anything the operator already created. Those objects are deleted along with their custom resource.

To keep a PVC the operator created, set it as the instance's `existingClaim` and let the operator reconcile before disabling `persistentVolumeClaims`. If you change both at once, the PVC is still deleted along with the instance.

## Limiting Namespaces

There are two separate settings, and both allow every namespace by default:

| Value | What it limits |
| --- | --- |
| `features.workloads.namespaces` | Only where Pocket ID itself can be deployed |
| `namespaces` | Everything the operator does, including the custom resources it reconciles and the Secrets it can read |

If you set both, every namespace in `features.workloads.namespaces` also has to be in `namespaces`.

### Only the Pocket ID Deployment

Most clusters only have one `PocketIDInstance`, so the operator doesn't need access to deploy anything in other namespaces. List the instance's namespace in `features.workloads.namespaces`:

```yaml
features:
  workloads:
    namespaces: ["pocket-id"]
```

This limits the operator's access to Deployments, StatefulSets, Services, Pods, PersistentVolumeClaims, HTTPRoutes and PodDisruptionBudgets. An instance in any other namespace won't be `Ready` unless it's [external](pocketidinstance.md#external-instance).

Users, OIDC clients and every other custom resource still work in all namespaces, so the operator can still read and create Secrets in the whole cluster. That's enough to get the access of any ServiceAccount. If that's a concern, set `namespaces` too.

### The Whole Operator

To limit everything the operator does, list every namespace it should work in, including the ones that only have users or OIDC clients:

```yaml
namespaces: ["pocket-id", "grafana"]
```

The operator can't access any other namespace, and ignores custom resources in them.

Every namespace in either list has to exist, otherwise the operator won't start the next time it restarts.

### Removing a Namespace

The operator has to clean up a namespace's custom resources before it loses access to it. Otherwise they can't be deleted, and if you delete the namespace it gets stuck in `Terminating`. To remove a namespace from `namespaces`:

1. Delete its custom resources and wait for them to be gone:

    ```sh
    kubectl delete -n grafana --all pocketidoidcclients,pocketidusers,pocketidusergroups,pocketidapis,pocketidcustomscopes,pocketidclaimmappingpolicies
    ```

    If the namespace has a `PocketIDInstance`, delete it last.

2. Remove the namespace from the list.
3. Delete the namespace if you don't need it anymore.

If a custom resource is already stuck, add its namespace back to the list. If the namespace is `Terminating`, that won't work, so remove the finalizers yourself and then delete anything left over in Pocket ID:

```sh
kubectl patch -n grafana pocketidoidcclient grafana --type=merge -p '{"metadata":{"finalizers":null}}'
```

## External Instances Only

If you only use [external instances](pocketidinstance.md#external-instance), the operator doesn't need access to deploy anything:

```yaml
features:
  workloads:
    enabled: false
```

### Read-Only Secrets

If you also don't want the operator to create Secrets, set `features.secretsCreate` to `false`. This has a few limitations:

- `PocketIDOIDCClient`: the credentials Secret isn't created, even if `spec.secret.enabled` is `true`. To use a client secret, create it yourself and set `spec.clientSecretRef`. `spec.clientSecretRotation` and the `pocketid.internal/regenerate-client-secret` annotation do nothing.
- `PocketIDUser`: the `<user>-user-data` Secret isn't created, and `spec.apiKeys` and login codes can't be used.

The operator can still read every Secret in the namespaces it can access. To only allow the ones your custom resources use, list their names in `rbac.secretNames`. Each name is allowed in all of those namespaces.

```yaml
features:
  workloads:
    enabled: false
  secretsCreate: false
rbac:
  secretNames: ["pocket-id-admin-token"]
```

## Using Your Own RBAC

To create the roles and bindings yourself, set `rbac.create` to `false`. This includes the ones for leader election, which aren't needed if `operator.leaderElection` is `false`. To use an existing ServiceAccount, set `serviceAccount.create` to `false` and `serviceAccount.name` to its name.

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

To limit the operator to specific namespaces, replace each ClusterRoleBinding with a RoleBinding in every namespace and add `--namespaces=pocket-id,grafana` to the operator.

To only limit where it can deploy Pocket ID, do that for the `workloads`, `persistentvolumeclaims`, `httproutes` and `poddisruptionbudgets` ClusterRoleBindings and add `--workload-namespaces=pocket-id` instead.
