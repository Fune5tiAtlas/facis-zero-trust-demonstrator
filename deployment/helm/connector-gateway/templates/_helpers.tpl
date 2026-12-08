{{- define "gateway.validate" -}}
{{- $v := .Values -}}
{{- if eq $v.egress.enabled $v.ingress.enabled -}}{{ fail "exactly one of egress.enabled and ingress.enabled: a release is one role" }}{{- end -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $v.image.digest) -}}{{ fail "image.digest must be a sha256 digest" }}{{- end -}}
{{- if hasKey $v.podAnnotations "proxy.istio.io/config" -}}{{ fail "podAnnotations: proxy.istio.io/config is refused at admission in a plane namespace (zone-policy)" }}{{- end -}}
{{- if $v.egress.enabled -}}
{{- if not $v.trustDomain -}}{{ fail "trustDomain is required for the egress role" }}{{- end -}}
{{- if empty $v.egress.callers -}}{{ fail "egress.callers: at least one caller" }}{{- end -}}
{{- range $v.egress.callers -}}
{{- if or (not .serviceAccount) (empty .podSelector) -}}{{ fail "every egress caller needs serviceAccount and podSelector" }}{{- end -}}
{{- end -}}
{{- $p := $v.egress.peer -}}
{{- if not $p.name -}}{{ fail "egress.peer.name is required" }}{{- end -}}
{{- if $v.egress.channel.enabled -}}
{{- if not $p.serverName -}}{{ fail "egress.peer.serverName is required in the channel mode: the DNS name on the peer entry's certificate" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$" $p.serverName) -}}{{ fail "egress.peer.serverName must be a DNS name in the channel mode, not an address" }}{{- end -}}
{{- if regexMatch "^[0-9.]+$" $p.serverName -}}{{ fail "egress.peer.serverName must be a DNS name in the channel mode, not an address" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $v.egress.channel.service)) -}}{{ fail "egress.channel.service must be the attested egress Service of this namespace" }}{{- end -}}
{{- include "gateway.port" (list "egress.channel.port" $v.egress.channel.port) -}}
{{- $d := $v.egress.channel.dns -}}
{{- if or (not $d.namespace) (empty $d.podSelector) (empty $d.ports) -}}{{ fail "egress.channel.dns needs namespace, podSelector and ports" }}{{- end -}}
{{- range $d.ports -}}{{- include "gateway.port" (list "egress.channel.dns.ports" .) -}}{{- end -}}
{{- $mc := toString $v.egress.channel.maxConnections -}}
{{- if or (not (regexMatch "^[1-9][0-9]{0,2}$" $mc)) (ge (atoi $mc) 128) -}}{{ fail "egress.channel.maxConnections must be an integer from 1 to 127: the attested gateway accepts at most 128 connections per role" }}{{- end -}}
{{- else -}}
{{- if not (regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}$" $p.address) -}}{{ fail "egress.peer.address must be the peer entry's IPv4 address" }}{{- end -}}
{{- include "gateway.port" (list "egress.peer.port" $p.port) -}}
{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $p.caCert) -}}{{ fail "egress.peer.caCert must hold the PEM CA certificate of the peer entry" }}{{- end -}}
{{- if and $p.connectTimeout (not (regexMatch "^[1-9][0-9]*(ms|s)$" (toString $p.connectTimeout))) -}}{{ fail "egress.peer.connectTimeout must be a duration in ms or s, e.g. 15s" }}{{- end -}}
{{- $mcd := include "gateway.maxConnectionSeconds" . -}}
{{- if and $v.egress.channel.enabled (ge (atoi $mcd) 870) -}}{{ fail "egress.peer.maxConnectionDuration must be below 14m30s in the channel mode: the channel's 15 minutes minus the route's 30 s, so a connection ends before its channel is cut" }}{{- end -}}
{{- end -}}
{{- if and $v.egress.channel.enabled (not $v.egress.enabled) -}}{{ fail "egress.channel is a mode of the egress role" }}{{- end -}}
{{- if and $v.ingress.behindChannel.enabled (not $v.ingress.enabled) -}}{{ fail "ingress.behindChannel is a mode of the ingress role" }}{{- end -}}
{{- if $v.ingress.enabled -}}
{{- if $v.ingress.behindChannel.enabled -}}
{{- if or (not $v.ingress.tlsSecret) (not $v.ingress.upstream.name) -}}{{ fail "ingress.tlsSecret and ingress.upstream.name are required" }}{{- end -}}
{{- if not $v.trustDomain -}}{{ fail "trustDomain is required behind the channel: the attested ingress's principal" }}{{- end -}}
{{- if ne (toString $v.ingress.service.type) "ClusterIP" -}}{{ fail "ingress.service.type must be ClusterIP behind the channel: the zone's public address belongs to the attested ingress" }}{{- end -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" (toString $v.ingress.behindChannel.serviceAccount)) -}}{{ fail "ingress.behindChannel.serviceAccount must be the attested ingress's service account" }}{{- end -}}
{{- else if or (not $v.ingress.tlsSecret) (not $v.ingress.upstream.name) (empty $v.ingress.sourceRanges) -}}{{ fail "ingress.tlsSecret, ingress.upstream.name and ingress.sourceRanges are required" }}{{- end -}}
{{- include "gateway.port" (list "ingress.port" $v.ingress.port) -}}
{{- $a := $v.ingress.peerAllowList -}}
{{- if $a.enabled -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $a.image.digest) -}}{{ fail "ingress.peerAllowList.image.digest must be a sha256 digest" }}{{- end -}}
{{- if not (has $a.zone (list "a" "b")) -}}{{ fail "ingress.peerAllowList.zone must be a or b" }}{{- end -}}
{{- if not (regexMatch "^https?://[^/]+" $a.tspaUrl) -}}{{ fail "ingress.peerAllowList.tspaUrl must be the TSPA's http(s) URL" }}{{- end -}}
{{- if or (not $a.framework) (not (hasPrefix "did:web:" $a.issuerDid)) -}}{{ fail "ingress.peerAllowList.framework and a did:web issuerDid are required" }}{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" $a.clientCaCert) -}}{{ fail "ingress.peerAllowList.clientCaCert must hold the PEM CA certificate of the counter-connectors" }}{{- end -}}
{{- if empty $a.egress -}}{{ fail "ingress.peerAllowList.egress: the lane to the trust list is required" }}{{- end -}}
{{- /* Every rule names its destinations and its ports: a rule without them would open every address or
port. A destination is selectors, or the one address of the trust-list lane (an edge hop), held to its
shape here, at install, where its address is given. */ -}}
{{- $byAddress := false -}}
{{- range $r := $a.egress -}}
{{- if not (and (kindIs "map" $r) (kindIs "slice" $r.to) $r.to (kindIs "slice" $r.ports) $r.ports) -}}{{ fail "ingress.peerAllowList.egress: every rule names its destinations (to) and its ports: a rule without them opens every address or port" }}{{- end -}}
{{- range $t := $r.to -}}
{{- if not (kindIs "map" $t) -}}{{ fail "ingress.peerAllowList.egress: a destination is selectors or one ipBlock" }}
{{- else if hasKey $t "ipBlock" -}}{{- $byAddress = true -}}
{{- else if not (or (hasKey $t "podSelector") (hasKey $t "namespaceSelector")) -}}{{ fail "ingress.peerAllowList.egress: a destination is selectors or one ipBlock" }}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $byAddress -}}{{- include "gateway.trustListHop" $a -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The trust-list lane by address, the entry's edge hop to TRAIN's public entry: exactly one rule to one
IPv4 /32 without except, on TCP edgeHop.port (443). Its address is never unroutable (this network,
loopback, link-local, multicast, reserved) and never private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
100.64.0.0/10, where the cluster's own Service and pod ranges are) unless edgeHop.privateAddress, which kind
alone sets: its nodes are on Docker's private network. */}}
{{- define "gateway.trustListHop" -}}
{{- $a := . -}}{{- $hop := $a.edgeHop | default dict -}}
{{- $port := $hop.port | default 443 -}}
{{- include "gateway.port" (list "ingress.peerAllowList.edgeHop.port" $port) -}}
{{- $shape := printf "ingress.peerAllowList.egress: the trust-list lane by address is one rule to one IPv4 /32 without except, on TCP %v" $port -}}
{{- if ne (len $a.egress) 1 -}}{{ fail $shape }}{{- end -}}
{{- $r := index $a.egress 0 -}}
{{- if or (ne (keys $r | sortAlpha | join ",") "ports,to") (ne (len $r.to) 1) (ne (len $r.ports) 1) -}}{{ fail $shape }}{{- end -}}
{{- $t := index $r.to 0 -}}{{- $p := index $r.ports 0 -}}
{{- if or (ne (keys $t | sortAlpha | join ",") "ipBlock") (not (kindIs "map" $t.ipBlock)) -}}{{ fail $shape }}{{- end -}}
{{- if or (not (kindIs "map" $p)) (ne (keys $p | sortAlpha | join ",") "port,protocol") (ne (toString $p.protocol) "TCP") (ne (toString $p.port) (toString $port)) -}}{{ fail $shape }}{{- end -}}
{{- $cidr := toString (dig "cidr" "" $t.ipBlock) -}}
{{- if not $cidr -}}{{ fail "ingress.peerAllowList.egress: an ipBlock lane needs its address (cidr), given at install" }}{{- end -}}
{{- if ne (keys $t.ipBlock | sortAlpha | join ",") "cidr" -}}{{ fail $shape }}{{- end -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])" -}}
{{- if not (regexMatch (printf "^%s(\\.%s){3}/32$" $octet $octet) $cidr) -}}{{ fail $shape }}{{- end -}}
{{- $o := splitList "." (trimSuffix "/32" $cidr) -}}{{- $x := atoi (index $o 0) -}}{{- $y := atoi (index $o 1) -}}
{{- $never := "" -}}
{{- if eq $x 0 -}}{{- $never = "in 0.0.0.0/8 (this network)" -}}
{{- else if eq $x 127 -}}{{- $never = "in 127.0.0.0/8 (loopback)" -}}
{{- else if and (eq $x 169) (eq $y 254) -}}{{- $never = "in 169.254.0.0/16 (link-local)" -}}
{{- else if and (ge $x 224) (lt $x 240) -}}{{- $never = "in 224.0.0.0/4 (multicast)" -}}
{{- else if ge $x 240 -}}{{- $never = "in 240.0.0.0/4 (reserved, with the broadcast address)" -}}
{{- end -}}
{{- if $never -}}{{ fail (printf "ingress.peerAllowList.egress: %s is %s, never the public entry's address" $cidr $never) }}{{- end -}}
{{- $private := "" -}}
{{- if eq $x 10 -}}{{- $private = "10.0.0.0/8" -}}
{{- else if and (eq $x 172) (ge $y 16) (lt $y 32) -}}{{- $private = "172.16.0.0/12" -}}
{{- else if and (eq $x 192) (eq $y 168) -}}{{- $private = "192.168.0.0/16" -}}
{{- else if and (eq $x 100) (ge $y 64) (lt $y 128) -}}{{- $private = "100.64.0.0/10" -}}
{{- end -}}
{{- if and $private (not $hop.privateAddress) -}}{{ fail (printf "ingress.peerAllowList.egress: %s is in %s, a private range (the cluster's own Service and pod ranges are private): the public entry's address is public (edgeHop.privateAddress is for kind alone)" $cidr $private) }}{{- end -}}
{{- end -}}

{{/* A policy port is one TCP port, 1-65535: a zero, empty or absent port would open every port. */}}
{{- define "gateway.port" -}}
{{- $name := index . 0 -}}{{- $p := toString (index . 1) -}}
{{- if not (regexMatch "^[1-9][0-9]{0,4}$" $p) -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- if gt (atoi $p) 65535 -}}{{ fail (printf "%s must be one TCP port, 1-65535" $name) }}{{- end -}}
{{- end -}}

{{/* The peer cluster's maximum connection duration, in seconds: egress.peer.maxConnectionDuration (<n>m,
<n>s or <n>m<n>s, at most four digits each, so the sum cannot wrap), 14m when empty in the channel mode,
nothing when empty in the direct mode. */}}
{{- define "gateway.maxConnectionSeconds" -}}
{{- $v := .Values -}}
{{- $d := toString ($v.egress.peer.maxConnectionDuration | default "") -}}
{{- if and (not $d) $v.egress.channel.enabled -}}{{- $d = "14m" -}}{{- end -}}
{{- if $d -}}
{{- if not (regexMatch "^([0-9]{1,4}m)?([0-9]{1,4}s)?$" $d) -}}{{ fail "egress.peer.maxConnectionDuration must be a duration in m and s of at most four digits each, e.g. 14m" }}{{- end -}}
{{- $total := add (mul (atoi (trimSuffix "m" (regexFind "^[0-9]+m" $d))) 60) (atoi (trimSuffix "s" (regexFind "[0-9]+s$" $d))) -}}
{{- if lt $total 1 -}}{{ fail "egress.peer.maxConnectionDuration must be a duration in m and s, e.g. 14m" }}{{- end -}}
{{- $total -}}
{{- end -}}
{{- end -}}

{{/* The subject alternative name checked on the peer entry's certificate. */}}
{{- define "gateway.peerName" -}}{{ default .Values.egress.peer.address .Values.egress.peer.serverName }}{{- end -}}

{{/* One JSON line per request on stdout: the record that application traffic crossed the zone boundary
here. No credential, body or header beyond these is logged. Called with (dict "role" <role>) or, for the
egress role, (dict "role" <role> "peer" <server name>): `peer` names the peer entry in both egress modes,
since `upstream` is the local attested egress Service's address in the channel mode. */}}
{{- define "gateway.accessLog" -}}
access_log:
  - name: envoy.access_loggers.stdout
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
      log_format:
        json_format:
          time: "%START_TIME%"
          role: {{ .role | quote }}
          {{- if .peer }}
          peer: {{ .peer | quote }}
          {{- end }}
          method: "%REQ(:METHOD)%"
          path: "%REQ(:PATH)%"
          status: "%RESPONSE_CODE%"
          flags: "%RESPONSE_FLAGS%"
          upstream: "%UPSTREAM_HOST%"
          user_agent: "%REQ(USER-AGENT)%"
          request_id: "%REQ(X-REQUEST-ID)%"
{{- end -}}
