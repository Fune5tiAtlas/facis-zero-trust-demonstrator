{{- define "seed-credential.labels" -}}
app.kubernetes.io/name: seed-credential
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Fail early on values the Job cannot run with. */}}
{{- define "seed-credential.validate" -}}
{{- if not (regexMatch "^[0-9]+$" (.Values.openbao.keyVersion | toString)) -}}
{{- fail "openbao.keyVersion must be a non-negative integer" -}}
{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" (.Values.image.digest | toString)) -}}
{{- fail "image.digest must be a sha256 digest; the Job runs by digest only" -}}
{{- end -}}
{{- if not (has .Values.openbao.auth.method (list "token" "kubernetes")) -}}
{{- fail "openbao.auth.method must be token or kubernetes" -}}
{{- end -}}
{{- if and (eq .Values.openbao.auth.method "kubernetes") (not .Values.openbao.auth.role) -}}
{{- fail "openbao.auth.method kubernetes needs openbao.auth.role" -}}
{{- end -}}
{{- if eq .Values.openbao.auth.method "kubernetes" -}}
{{- $mount := .Values.openbao.auth.mount | toString -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}(/[A-Za-z0-9._-]{1,128})*$" $mount)) (regexMatch "(^|/)[.]{1,2}(/|$)" $mount) -}}
{{- fail "openbao.auth.mount must be a mount path: segments of 1-128 characters from A-Z, a-z, 0-9, '.', '_' and '-', joined by '/', none of them '.' or '..'" -}}
{{- end -}}
{{- if not (and (kindIs "string" .Values.openbao.auth.audience) (regexMatch "^[!-~]{1,256}$" (.Values.openbao.auth.audience | toString))) -}}
{{- fail "openbao.auth.audience must be 1-256 printable characters without spaces" -}}
{{- end -}}
{{- $exp := int .Values.openbao.auth.expirationSeconds -}}
{{- if or (lt $exp 600) (gt $exp 86400) -}}
{{- fail "openbao.auth.expirationSeconds must be 600 or more (the kubelet's minimum) and at most 86400 (a day: the login token stays short-lived)" -}}
{{- end -}}
{{- end -}}
{{- if and (eq .Values.openbao.auth.method "token") (not (and .Values.openbao.existingSecret (regexMatch "^[A-Za-z0-9._-]+$" (.Values.openbao.tokenKey | toString)))) -}}
{{- fail "openbao.existingSecret and openbao.tokenKey are required with openbao.auth.method token" -}}
{{- end -}}
{{- if not (regexMatch "^https://[^/?#]+" (.Values.issuer | toString)) -}}
{{- fail "issuer must be an https URI" -}}
{{- end -}}
{{- if not .Values.credential.jti -}}
{{- fail "credential.jti is required: the seeded credential's stable id" -}}
{{- end -}}
{{- $name := "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$" -}}
{{- if or (not (regexMatch $name (.Values.credential.role | toString))) (and (ne (.Values.credential.entitlement | toString) "") (not (regexMatch $name (.Values.credential.entitlement | toString)))) -}}
{{- fail "credential.role and credential.entitlement (empty: a role only) must each be 1 to 128 letters, digits, '.', '_', ':' or '-', starting with a letter or digit" -}}
{{- end -}}
{{- if eq (.Values.credential.role | toString) "unverified" -}}
{{- fail "credential.role unverified is the role a verifier writes when it read no credential; issue another" -}}
{{- end -}}
{{- if not (regexMatch "^https?://[^/?#]+/" (.Values.credential.statusURI | toString)) -}}
{{- fail "credential.statusURI must be the status list's absolute URL" -}}
{{- end -}}
{{- range $d := list .Values.credential.validity .Values.credential.minRemaining -}}
{{- if not (regexMatch "^[1-9][0-9]*(s|m|h)$" ($d | toString)) -}}
{{- fail "credential.validity and credential.minRemaining must be positive durations (s, m or h)" -}}
{{- end -}}
{{- end -}}
{{- if or (not .Values.secret.namespace) (not .Values.secret.name) (eq .Values.secret.credentialKey .Values.secret.holderKeyKey) -}}
{{- fail "secret.namespace and secret.name are required, and its two keys must differ" -}}
{{- end -}}
{{- if not (kindIs "bool" .Values.openbao.headerJWK) -}}
{{- fail "openbao.headerJWK must be true or false" -}}
{{- end -}}
{{- $h := .Values.holder | default dict -}}
{{- if or $h.transitMount $h.transitKey -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}(/[A-Za-z0-9._-]{1,128})*$" ($h.transitMount | toString))) (regexMatch "(^|/)\\.{1,2}(/|$)" ($h.transitMount | toString)) -}}
{{- fail "holder.transitMount must be the wallet's transit mount path, e.g. ocm/zone-a, set with holder.transitKey" -}}
{{- end -}}
{{- if or (not (regexMatch "^[A-Za-z0-9._-]{1,128}$" ($h.transitKey | toString))) (has ($h.transitKey | toString) (list "." "..")) -}}
{{- fail "holder.transitKey must be the wallet's transit key name, e.g. wallet-zone-a, set with holder.transitMount" -}}
{{- end -}}
{{- end -}}
{{- if .Values.mesh.enabled -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" (.Values.mesh.trustDomain | toString)) -}}
{{- fail "mesh.trustDomain must be the zone's literal trust domain" -}}
{{- end -}}
{{- end -}}
{{- end -}}
