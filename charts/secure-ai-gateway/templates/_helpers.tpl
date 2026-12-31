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

{{/* proxy.forwardedAllowIps without spaces. uvicorn takes an entry it can't read for a name that never matches, and with "*" it takes the
first address of the header, which is the client's own claim: so both are refused here. */}}
{{- define "sag.forwardedAllowIps" -}}
{{- $out := list }}
{{- range $entry := splitList "," (.Values.proxy.forwardedAllowIps | toString) }}
{{- $entry = trim $entry }}
{{- if $entry }}
{{- $v4 := "((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])[.]){3}(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(/([1-9]|[12][0-9]|3[0-2]))?" }}
{{- $v6 := "[0-9a-fA-F]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*(/([1-9][0-9]?|1[01][0-9]|12[0-8]))?" }}
{{- if not (regexMatch (printf "^(%s|%s)$" $v4 $v6) $entry) }}
{{- fail (printf "proxy.forwardedAllowIps: %q is not an IP address or a network of proxies (\"*\" and /0 would let every client choose its address)" $entry) }}
{{- end }}
{{- $out = append $out $entry }}
{{- end }}
{{- end }}
{{- join "," $out }}
{{- end }}
