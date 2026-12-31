{{- define "sag.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "sag.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else if contains (include "sag.name" .) .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "sag.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "sag.selectorLabels" -}}
app.kubernetes.io/name: {{ include "sag.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "sag.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "sag.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "sag.redisName" -}}
{{- printf "%s-redis" (include "sag.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "sag.auditSecretName" -}}
{{- printf "%s-audit" (include "sag.fullname" . | trunc 57 | trimSuffix "-") -}}
{{- end -}}

{{/* The gateway config (gateway.yaml). The chart owns rate_limit.backend: redis when the bundled
     Redis is enabled, memory otherwise. */}}
{{- define "sag.config" -}}
{{- $cfg := deepCopy .Values.config -}}
{{- $rl := dict -}}
{{- if hasKey $cfg "rate_limit" }}{{- $rl = get $cfg "rate_limit" -}}{{- end -}}
{{- $_ := set $rl "backend" (ternary "redis" "memory" .Values.redis.enabled) -}}
{{- $_ := set $cfg "rate_limit" $rl -}}
{{- toYaml $cfg -}}
{{- end -}}
