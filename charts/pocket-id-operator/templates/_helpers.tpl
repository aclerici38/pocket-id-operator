{{/* Chart name, truncated to the 63-character label limit */}}
{{- define "pocket-id-operator.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Chart name and version for the helm.sh/chart label */}}
{{- define "pocket-id-operator.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* Common labels */}}
{{- define "pocket-id-operator.labels" -}}
helm.sh/chart: {{ include "pocket-id-operator.chart" . }}
{{ include "pocket-id-operator.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/* Name and instance labels */}}
{{- define "pocket-id-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pocket-id-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/* Name of the operator's ServiceAccount */}}
{{- define "pocket-id-operator.serviceAccountName" -}}
{{- .Values.serviceAccount.name | default "pocket-id-operator" }}
{{- end }}

{{/* Arguments turning features off */}}
{{- define "pocket-id-operator.featureArgs" -}}
{{- $workloads := .Values.features.workloads }}
{{- if and $workloads.enabled (not .Values.features.secretsCreate) }}
{{- fail "features.secretsCreate can only be false when features.workloads.enabled is also false" }}
{{- end }}
{{- if and $workloads.enabled $workloads.namespaces }}
{{- range $workloads.namespaces }}
{{- if and $.Values.namespaces (not (has . $.Values.namespaces)) }}
{{- fail (printf "features.workloads.namespaces has %s, which is missing from namespaces" .) }}
{{- end }}
{{- end }}
- --workload-namespaces={{ join "," $workloads.namespaces }}
{{- end }}
{{- $sub := index .Values "pocket-id-instance" }}
{{- if and .Values.namespaces (not (has .Release.Namespace .Values.namespaces))
  (or $sub.instance.enabled $sub.users $sub.userGroups $sub.oidcClients $sub.apis $sub.customScopes $sub.claimMappingPolicies) }}
{{- fail (printf "pocket-id-instance creates resources in %s, which is missing from namespaces" .Release.Namespace) }}
{{- end }}
{{- range $name, $enabled := dict
  "workloads" $workloads.enabled
  "persistent-volume-claims" $workloads.persistentVolumeClaims
  "http-routes" $workloads.httpRoutes
  "pod-disruption-budgets" $workloads.podDisruptionBudgets
  "secrets-create" .Values.features.secretsCreate
}}
{{- if not $enabled }}
- --enable-{{ $name }}=false
{{- end }}
{{- end }}
{{- end }}
