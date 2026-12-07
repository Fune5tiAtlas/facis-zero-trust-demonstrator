{{- define "scenario-hooks.name" -}}scenario-hooks{{- end -}}

{{- define "scenario-hooks.labels" -}}
app.kubernetes.io/name: {{ include "scenario-hooks.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "scenario-hooks.selector" -}}
app.kubernetes.io/name: {{ include "scenario-hooks.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Fail early on values the runner cannot run with, or that would open its public listener. */}}
{{- define "scenario-hooks.validate" -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the runner is deployed by digest only" -}}
{{- end -}}
{{- range $k := list "participantURL" "resourceURL" -}}
{{- if not (regexMatch "^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?/?$" (index $.Values $k | toString)) -}}
{{- fail (printf "%s must be http(s)://host[:port] of the zone's service" $k) -}}
{{- end -}}
{{- end -}}
{{- if lt (int .Values.statusListSeconds) 1 -}}{{ fail "statusListSeconds must be a positive integer" }}{{- end -}}
{{- if not (regexMatch "^[1-9][0-9]*(ms|s|m)$" (.Values.bootstrapTimeout | toString)) -}}{{ fail "bootstrapTimeout must be a positive duration such as 120s" }}{{- end -}}
{{- if not (and .Values.database.existingSecret .Values.database.secretKey) -}}
{{- fail "database.existingSecret and database.secretKey must name the connection URL's Secret; the chart never carries the credential" -}}
{{- end -}}
{{- if not (and .Values.bearer.existingSecret .Values.bearer.secretKey) -}}
{{- fail "bearer.existingSecret and bearer.secretKey must name the bearer token's Secret; the chart never carries the token" -}}
{{- end -}}
{{- if not .Values.tls.existingSecret -}}
{{- fail "tls.existingSecret must name the kubernetes.io/tls Secret of the public name" -}}
{{- end -}}
{{- if not .Values.service.sourceRanges -}}
{{- fail "service.sourceRanges must name ORCE's egress range(s); the listener is never open to everyone" -}}
{{- end -}}
{{- range .Values.service.sourceRanges -}}
{{- $r := toString . -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" -}}
{{- if not (regexMatch (printf "^%s(\\.%s){3}/(1[6-9]|2[0-9]|3[0-2])$" $octet $octet) $r) -}}
{{- fail (printf "service.sourceRanges: %s must be an IPv4 CIDR no wider than /16 (ORCE's egress address, e.g. 192.0.2.10/32); 0.0.0.0/0 and ::/0 are refused" $r) -}}
{{- end -}}
{{- end -}}
{{- if ne (toString .Values.replicas) "1" -}}
{{- fail "replicas must be 1: the runner waits out caches and polls one Participant per call" -}}
{{- end -}}
{{- end -}}
