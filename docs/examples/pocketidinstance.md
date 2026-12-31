# PocketIDInstance Examples

Common `PocketIDInstance` configurations. For how each feature behaves see [the PocketIDInstance guide](../guides/pocketidinstance.md), and for every field see [the API reference](../reference/pocketidinstance.md).

## Full Featured Example

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  databaseUrl:
    valueFrom:
      secretKeyRef:
        name: pocket-id-db
        key: uri
  persistence:
    enabled: true
    existingClaim: pocket-id-data
  smtp:
    host: "smtp.example.com"
    port: 587
    from: "noreply@example.com"
    user: "smtpuser"
    password:
      valueFrom:
        secretKeyRef:
          name: smtp-creds
          key: password
    tls: "starttls"
  emailNotifications:
    verificationMode: "optional"
  ui:
    appName: "My SSO"
    sessionDuration: 1440
    appearance:
      layout: "classic"
      primary: "#3b82f6"
  userManagement:
    allowOwnAccountEdit: true
    allowUserSignups: "disabled"
  logging:
    level: "info"
    json: true
  metrics:
    enabled: true
  versionCheckDisabled: true
  auditLogRetentionDays: 30
  timezone: "America/New_York"
  localIPv6Ranges:
    - "fd00::/8"
    - "fe80::/10"
```

## StatefulSet With Operator-Managed PVC

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  deploymentType: StatefulSet
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  persistence:
    enabled: true
    size: 5Gi
```

## Stateless Deployment

With Postgres as the database, no persistent volume is required as long as the instance is configured to use an alternative file backend via postgres or in [S3](#s3-file-backend).

### Postgres File Backend

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  databaseUrl:
    valueFrom:
      secretKeyRef:
        name: pocket-id-db
        key: uri
  fileBackend: database
```

### S3 File Backend
Notice `fileBackend` is omitted, the operator automatically sets `FILE_BACKEND` to s3 when s3 is configured.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  databaseUrl:
    valueFrom:
      secretKeyRef:
        name: pocket-id-db
        key: uri
  s3:
    bucket: "pocket-id-uploads"
    region: "us-east-1"
    accessKeyId:
      valueFrom:
        secretKeyRef:
          name: s3-creds
          key: access-key
    secretAccessKey:
      valueFrom:
        secretKeyRef:
          name: s3-creds
          key: secret-key
```

## High Availability

Three active-active replicas sharing Postgres for both the database and the files.

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  replicas: 3
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  databaseUrl:
    valueFrom:
      secretKeyRef:
        name: pocket-id-db
        key: uri
  fileBackend: database
```

### Spreading Replicas Across Nodes

The selector matches the labels the operator puts on the instance's pods.

```yaml
spec:
  replicas: 3
  podTemplate:
    spec:
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: pocket-id
              app.kubernetes.io/instance: pocket-id
```

### Standalone Francis Runtime

The same replicas joining a standalone Francis runtime instead of the embedded one.

```yaml
spec:
  replicas: 3
  francis:
    addresses:
      - francis-0.francis-headless.francis.svc.cluster.local:7400
    hostPSK:
      valueFrom:
        secretKeyRef:
          name: francis-host-psk
          key: psk
```

## Persistence

### Custom Mount Path and SubPath

```yaml
spec:
  persistence:
    enabled: true
    size: 5Gi
    path: /data # override the default mount path
    subPath: pocket-id
```

### Extra Volume Mounts

```yaml
spec:
  podTemplate:
    spec:
      volumes:
        - name: custom-config
          configMap:
            name: pocket-id-custom-config
  persistence:
    extraVolumeMounts:
      - name: custom-config
        mountPath: /app/custom-config
        readOnly: true
```

## Branding assets

Pocket ID 3.1+ accepts one source per image. Use `filePath` for a file inside the Pocket ID container, for example from [an extra volume mount](#extra-volume-mounts). This locks the asset in the UI and works with `uiConfigDisabled: true`. The title font supports only `filePath`.

```yaml
spec:
  ui:
    assets:
      logoLight:
        url: https://assets.example.org/logo.svg
      logoDark:
        filePath: /app/custom-config/dark.svg
      font:
        filePath: /app/custom-config/title.woff2
  outboundAllowedHosts:
    applicationImage:
      - assets.example.org
```

Pocket ID downloads each `url` when first set or changed. This requires `config:write` and UI configuration enabled. Change the URL to refresh an image or overwrite a manual edit. For external instances, use URLs and configure any private download hosts on the external server.

Removing an asset deletes the image if its URL is recorded in `status.appliedAssetUrls`, even if someone has since replaced it in the UI. Pocket ID has no delete endpoint for the email logo, favicon, or square logo, so those images stay in place. A `filePath` override locks the API and delays removal of an earlier URL image until the override is removed.

## S3 File Backend

```yaml
spec:
  s3:
    bucket: "pocket-id-uploads"
    region: "us-east-1"
    endpoint: "https://minio.example.com"
    accessKeyId:
      valueFrom:
        secretKeyRef:
          name: s3-creds
          key: access-key
    secretAccessKey:
      valueFrom:
        secretKeyRef:
          name: s3-creds
          key: secret-key
    forcePathStyle: true
    disableDefaultIntegrityChecks: false
```

## SMTP

```yaml
spec:
  smtp:
    host: "smtp.example.com"
    port: 587
    from: "noreply@example.com"
    user: "smtpuser"
    password: # optional, supports value or valueFrom
      valueFrom:
        secretKeyRef:
          name: smtp-creds
          key: password
    tls: "starttls"
    skipCertVerify: false
```

## LDAP

```yaml
spec:
  ldap:
    url: "ldaps://ldap.example.com"
    bindDN: "cn=admin,dc=example,dc=com"
    bindPassword:
      valueFrom:
        secretKeyRef:
          name: ldap-creds
          key: password
    base: "dc=example,dc=com"
    skipCertVerify: false
    softDeleteUsers: false # disable instead of delete removed users
    adminGroupName: "pocket-id-admins"
    userSearchFilter: "(objectClass=person)"
    userGroupSearchFilter: "(objectClass=groupOfNames)"
    attributeMapping:
      userUniqueIdentifier: "uid"
      userUsername: "uid"
      userEmail: "mail"
      userFirstName: "givenName"
      userLastName: "sn"
      userDisplayName: "cn"
      groupMember: "member"
      groupName: "cn"
```

## User Management

```yaml
spec:
  userManagement:
    emailsVerified: false
    allowOwnAccountEdit: true
    requireUserEmail: true
    allowUserSignups: "disabled"
    signupDefaultCustomClaims:
      - key: department
        value: engineering
    signupDefaultUserGroupIds: # UUIDs of default groups
      - "550e8400-e29b-41d4-a716-446655440000"
```

## Logging

```yaml
spec:
  logging:
    level: "info" # debug, info, warn, error
    json: true # JSON log output
    queryArgs: false # SQL parameter values in debug logs and traces
```

## GeoIP

```yaml
spec:
  geoip:
    maxmindLicenseKey:
      valueFrom:
        secretKeyRef:
          name: maxmind
          key: license-key
    dbPath: "" # custom GeoLite2 DB path
    dbUrl: # custom download URL (supports value or valueFrom)
      value: "https://custom.example.com/GeoLite2-City.mmdb"
```

## HTTPRoute (Gateway API)

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  route:
    enabled: true
    name: pocket-id-route
    parentRefs:
      - group: gateway.networking.k8s.io
        kind: Gateway
        name: shared-gateway
        namespace: infra-gateway
```

### Freeform Route Spec

```yaml
spec:
  route:
    enabled: true
    parentRefs:
      - name: shared-gateway
    template:
      rules:
        # Appended after the operator's default Service backend rule
        - matches:
            - path:
                type: PathPrefix
                value: /readyz
          filters:
            - type: RequestRedirect
              requestRedirect:
                statusCode: 302
                path:
                  type: ReplaceFullPath
                  replaceFullPath: /healthz
```

## TLS With cert-manager

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: pocket-id-tls
  namespace: pocket-id
spec:
  secretName: pocket-id-tls
  dnsNames:
    - pocket-id.example.com
  issuerRef:
    name: letsencrypt
    kind: ClusterIssuer
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  tls:
    secretRef:
      name: pocket-id-tls
```

## Trusted Proxies Behind Cloudflare

```yaml
spec:
  # Pod is exposed directly to Cloudflare
  trustedProxies:
    enabled: true
    cidrs:
      - "173.245.48.0/20"
      - "103.21.244.0/22"
      # ... rest of https://www.cloudflare.com/ips/
```

## Metrics and ServiceMonitor

### Enable Metrics

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  encryptionKey:
    valueFrom:
      secretKeyRef:
        name: pocket-id-encryption
        key: key
  appUrl: "https://pocket-id.example.com"
  metrics:
    enabled: true
    # port: 9464  # default
```

### ServiceMonitor via Helm

```yaml
# values.yaml
pocket-id-instance:
  instance:
    enabled: true
    spec:
      metrics:
        enabled: true
    serviceMonitor:
      enabled: true
      # interval: 30s
      # labels: {}
```

### Standalone ServiceMonitor

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: pocket-id
  namespace: pocket-id
  labels:
    app.kubernetes.io/name: pocket-id
    app.kubernetes.io/instance: pocket-id
spec:
  endpoints:
    - port: metrics
      path: /metrics
      interval: 30s
  selector:
    matchLabels:
      app.kubernetes.io/name: pocket-id
      app.kubernetes.io/instance: pocket-id
```

## Pod Template

### Init container

```yaml
spec:
  podTemplate:
    spec:
      initContainers:
        - name: init-db
          image: ghcr.io/home-operations/postgres-init
          envFrom:
            - secretRef:
                name: pocket-id-db-secret
```

### Tolerations and node selector

```yaml
spec:
  podTemplate:
    spec:
      tolerations:
        - key: node-role
          operator: Equal
          value: storage
          effect: NoSchedule
      nodeSelector:
        kubernetes.io/arch: amd64
```

### Sidecar

```yaml
spec:
  podTemplate:
    spec:
      containers:
        - name: oauth2-proxy
          image: quay.io/oauth2-proxy/oauth2-proxy
          args:
            - --upstream=http://localhost:1411
            - --http-address=0.0.0.0:4180
```

## Service Template

```yaml
spec:
  serviceTemplate:
    type: LoadBalancer
    sessionAffinity: ClientIP
    ports:
      - name: extra
        port: 8080
        targetPort: 8080
```

## External Instance

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: pocket-id-api-key
  namespace: pocket-id
stringData:
  key: "your-api-key-here"
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  external:
    url: "https://auth.example.com"
    # Optional: send API requests to the in-cluster Service instead of url.
    apiUrl: "http://pocket-id.pocket-id.svc:1411"
    apiKeySecretRef:
      name: pocket-id-api-key
      key: key
```

### Client From Another Cluster

A home cluster's operator deploys Pocket ID, and a cloud cluster's operator adopts it as an external instance with a client the home operator manages. External Secrets copies the client's credentials between the clusters through a store both can reach.

On the home cluster, granting the [scopes](../reference/api-scopes.md) of the resources the cloud operator manages, here OIDC clients:

```yaml
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDOIDCClient
metadata:
  name: cloud-operator
  namespace: pocket-id
spec:
  # Keeps a rotated secret's predecessor valid until the new one reaches the cloud cluster.
  clientSecretOverlap: "1h"
  apiAccess:
    - builtIn: true
      clientPermissions:
        - clients:read
        - clients:write
        - groups:read
---
apiVersion: external-secrets.io/v1alpha1
kind: PushSecret
metadata:
  name: cloud-operator
  namespace: pocket-id
spec:
  refreshInterval: 15m
  secretStoreRefs:
    - name: my-store
      kind: ClusterSecretStore
  selector:
    secret:
      name: cloud-operator-oidc-credentials
  data:
    - match:
        secretKey: client_id
        remoteRef:
          remoteKey: pocket-id-cloud-operator
          property: client_id
    - match:
        secretKey: client_secret
        remoteRef:
          remoteKey: pocket-id-cloud-operator
          property: client_secret
```

On the cloud cluster:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: pocket-id-operator-client
  namespace: pocket-id
spec:
  refreshInterval: 15m
  secretStoreRef:
    name: my-store
    kind: ClusterSecretStore
  dataFrom:
    - extract:
        key: pocket-id-cloud-operator
---
apiVersion: pocketid.internal/v1alpha1
kind: PocketIDInstance
metadata:
  name: pocket-id
  namespace: pocket-id
spec:
  external:
    url: "https://auth.example.com"
    clientCredentials:
      # Or a plain value: clientID: {value: "your-client-id-here"}
      clientID:
        valueFrom:
          name: pocket-id-operator-client
          key: client_id
      clientSecretRef:
        name: pocket-id-operator-client
        key: client_secret
```
