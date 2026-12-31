# PocketIDAPI Examples

Common `PocketIDAPI` configurations. For how each feature behaves see [the PocketIDAPI guide](../guides/pocketidapi.md), and for every field see [the API reference](../reference/pocketidapi.md).

## OpenCloud MCP Server

[OpenCloud's MCP server](https://github.com/opencloud-eu/opencloud-mcp) uses [token exchange](../guides/pocketidapi.md#token-exchange) to access OpenCloud as the signed-in user. This example uses Claude Code as the MCP client.

### APIs

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDAPI
metadata:
  name: opencloud-mcp
  namespace: pocket-id
spec:
  name: OpenCloud MCP
  resource: https://mcp.example.com/mcp
  tokenExchange:
    clientRef:
      name: opencloud-mcp
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDAPI
metadata:
  name: opencloud
  namespace: pocket-id
spec:
  name: OpenCloud
  resource: https://cloud.example.com
```

### Clients

`opencloud-mcp` is the MCP server's own client, which it uses to exchange tokens. `claude-code` is what users sign in with.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: opencloud-mcp
  namespace: pocket-id
spec:
  name: OpenCloud MCP
  allowedUserGroups:
    - name: opencloud-users
  apiAccess:
    - apiRef:
        name: opencloud
      delegatedAccess: true
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: claude-code
  namespace: pocket-id
spec:
  name: Claude Code
  clientID: claude-code
  isPublic: true
  pkceEnabled: true
  callbackUrls:
    - http://localhost:8080/callback
  allowedUserGroups:
    - name: opencloud-users
  apiAccess:
    - apiRef:
        name: opencloud-mcp
      delegatedAccess: true
```

To let any MCP client that supports [Client ID Metadata Documents](../guides/pocketidapi.md#granting-metadata-document-clients) connect, set `cimdAccess: true` on the `opencloud-mcp` API instead of creating a client for each one.

### MCP Server

`OPENCLOUD_URL` and `OPENCLOUD_MCP_RESOURCE` must match the `resource` of each API.

```yaml
env:
  - name: OPENCLOUD_URL
    value: https://cloud.example.com
  - name: OPENCLOUD_MCP_LISTEN
    value: ":8090"
  - name: OPENCLOUD_MCP_RESOURCE
    value: https://mcp.example.com/mcp
  - name: OPENCLOUD_MCP_OIDC_ISSUER
    valueFrom:
      secretKeyRef:
        name: opencloud-mcp-oidc-credentials
        key: issuer_url
  - name: OPENCLOUD_MCP_OIDC_CLIENT_ID
    valueFrom:
      secretKeyRef:
        name: opencloud-mcp-oidc-credentials
        key: client_id
  - name: OPENCLOUD_MCP_OIDC_CLIENT_SECRET
    valueFrom:
      secretKeyRef:
        name: opencloud-mcp-oidc-credentials
        key: client_secret
```

### OpenCloud

If `PROXY_OIDC_AUDIENCES` is set, add OpenCloud's `resource` to it so the exchanged tokens are accepted:

```yaml
env:
  - name: PROXY_OIDC_AUDIENCES
    value: opencloud-web,https://cloud.example.com
```

### Claude Code

```sh
claude mcp add --transport http --client-id claude-code --callback-port 8080 opencloud https://mcp.example.com/mcp
```
