# shellcheck shell=bash
# shellcheck disable=SC2034,SC2154 # the caller sets the names read here and reads the ones set here
# The IF-01 route of the IONOS demonstrator and the application ORCE on a kind cluster, for the scripts
# that source it (kind.sh beside this file, scripts/verify-live-journey/zone.sh). The caller sets root,
# EVID, PRIVATE, CHAIN, REG, HOST_REG, node, obs, app, idns, origin, issuer, the images, die, k, step and
# until_true. Three functions, called in this order:
#   feed_collector   the node collector and the central entry
#   feed_bridge      the bridge and its forwarder; needs sources (name@namespace, comma-separated)
#                    Both read the zone feed_zone names, zone-b when it is not set.
#   application      Keycloak, the TLS front and the ORCE, forwarded to this host's port 8443; needs
#                    guard_run, policy_run and participant_run. Optional: orce_env, orce_mounts and
#                    orce_volumes (YAML lines for the pod), orce_settings (a file added to settings.js)
#                    and orce_ca (a certificate the process trusts beside the run's own CA)

feed_collector() {
step "The node collector and the central entry (rendered chain, two processes)"
python3 - "$CHAIN" "$PRIVATE/node.yaml" "$PRIVATE/entry.yaml" "${feed_zone:-zone-b}" <<'PY'
import sys, yaml, copy
c = yaml.safe_load(open(sys.argv[1]))
tel = {"metrics": {"level": "none"}}
node = {"receivers": {"file_log": c["receivers"]["file_log"]},
        "processors": {p: c["processors"][p] for p in c["service"]["pipelines"]["logs/node"]["processors"]},
        "exporters": {"otlp_grpc/to-entry": {"endpoint": "otel-entry:4319", "tls": {"insecure": True}}},
        "service": {"telemetry": tel, "pipelines": {"logs/node": c["service"]["pipelines"]["logs/node"]}}}
# The kind node's own pods are many; the node collector reads every pod as on a zone.
entry_pl = c["service"]["pipelines"]["logs/entry"]
s = yaml.safe_dump({"receivers": {"otlp/zone-a": c["receivers"]["otlp/zone-a"]},
        "processors": {p: c["processors"][p] for p in entry_pl["processors"]},
        "exporters": {"file/zone-a": c["exporters"]["file/zone-a"]},
        "service": {"telemetry": tel, "pipelines": {"logs/entry": entry_pl}}})
zone = sys.argv[4]
entry = yaml.safe_load(s.replace("zone-a", zone))
entry["receivers"][f"otlp/{zone}"]["protocols"]["grpc"]["endpoint"] = "0.0.0.0:4319"
entry["exporters"][f"file/{zone}"]["path"] = f"/var/lib/ztd-logs/{zone}.jsonl"
yaml.safe_dump(node, open(sys.argv[2], "w")); yaml.safe_dump(entry, open(sys.argv[3], "w"))
PY
cp "$PRIVATE/node.yaml" "$EVID/collector-node.yaml"; cp "$PRIVATE/entry.yaml" "$EVID/collector-entry.yaml"
k create ns $obs --dry-run=client -o yaml | k apply -f - >/dev/null
k -n $obs create configmap otel-chain --from-file=node.yaml="$PRIVATE/node.yaml" --from-file=entry.yaml="$PRIVATE/entry.yaml" \
  --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: otel-entry-logs, namespace: $obs}
spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 200Mi}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: otel-entry, namespace: $obs}
spec:
  replicas: 1
  selector: {matchLabels: {app: otel-entry}}
  template:
    metadata: {labels: {app: otel-entry}}
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001}
      containers:
        - name: entry
          image: $OTEL_COLLECTOR_IMAGE
          args: [--config=/cfg/entry.yaml]
          volumeMounts: [{name: cfg, mountPath: /cfg}, {name: logs, mountPath: /var/lib/ztd-logs}]
      volumes: [{name: cfg, configMap: {name: otel-chain}}, {name: logs, persistentVolumeClaim: {claimName: otel-entry-logs}}]
---
apiVersion: v1
kind: Service
metadata: {name: otel-entry, namespace: $obs}
spec: {selector: {app: otel-entry}, ports: [{name: grpc, port: 4319}]}
---
# Reads the entry's files for the record (the collector image has no shell), as the entry's user.
apiVersion: v1
kind: Pod
metadata: {name: entry-reader, namespace: $obs}
spec:
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001}
  containers:
    - name: c
      image: $CURL_IMAGE
      command: [sleep, "86400"]
      volumeMounts: [{name: logs, mountPath: /var/lib/ztd-logs, readOnly: true}]
  volumes: [{name: logs, persistentVolumeClaim: {claimName: otel-entry-logs}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: otel-node, namespace: $obs}
spec:
  replicas: 1
  selector: {matchLabels: {app: otel-node}}
  template:
    metadata: {labels: {app: otel-node}}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: node
          image: $OTEL_COLLECTOR_IMAGE
          args: [--config=/cfg/node.yaml]
          securityContext: {runAsUser: 0}
          env: [{name: MY_POD_IP, valueFrom: {fieldRef: {fieldPath: status.podIP}}}, {name: OTEL_K8S_NODE_NAME, valueFrom: {fieldRef: {fieldPath: spec.nodeName}}}]
          volumeMounts: [{name: cfg, mountPath: /cfg}, {name: pods, mountPath: /var/log/pods, readOnly: true}]
      volumes: [{name: cfg, configMap: {name: otel-chain}}, {name: pods, hostPath: {path: /var/log/pods}}]
EOF
k -n $obs rollout status deploy/otel-entry --timeout=300s >/dev/null || die "otel-entry"
k -n $obs rollout status deploy/otel-node --timeout=300s >/dev/null || die "otel-node"
}

feed_bridge() {
step "The feed bridge (tls-proxy) and its forwarder"
# The bridge and forwarder image from the working tree (the forwarder's --log-events is this branch's).
docker build -q -f deployment/docker/feed-bridge/Dockerfile -t "$HOST_REG/feed-bridge:zt74" . >/dev/null || die "feed-bridge image"
docker push -q "$HOST_REG/feed-bridge:zt74" >/dev/null || die "feed-bridge push"
bridge_digest=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$HOST_REG/feed-bridge:zt74" | grep "^$HOST_REG/" | sed 's/.*@//')
echo "feed-bridge: $REG/feed-bridge@$bridge_digest" >> "$EVID/run.txt"
[ -n "$bridge_digest" ] || die "feed-bridge digest"
cat > "$EVID/bridge-values.yaml" <<EOF
exposure: tls-proxy
image: {repository: $REG/feed-bridge, digest: "$bridge_digest"}
tlsProxy:
  image: {repository: docker.io/envoyproxy/envoy, digest: "${ENVOY_IMAGE##*@}"}
  readers: [{namespace: $app, podLabels: {app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}}]
forwarder:
  logEvents: true
  zones:
    ${feed_zone:-zone-b}: [${sources//,/, }]
EOF
helm upgrade --install ztd-feed-bridge deployment/helm/feed-bridge -n $obs -f "$EVID/bridge-values.yaml" --wait --timeout 6m > "$EVID/bridge-install.txt" 2>&1 \
  || die "bridge: $(tail -3 "$EVID/bridge-install.txt")"
k -n $obs get secret ztd-feed-bridge-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "$EVID/bridge-ca.crt"
}

application() {
step "Local CA and the TLS front's certificate for ui.zt74.test and id.zt74.test"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$PRIVATE/ca.key" -out "$EVID/local-ca.crt" -days 2 -subj /CN=zt74-local-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$PRIVATE/front.key" -out "$PRIVATE/front.csr" -subj /CN=ui.zt74.test >/dev/null 2>&1
printf 'subjectAltName=DNS:ui.zt74.test,DNS:id.zt74.test\nextendedKeyUsage=serverAuth\n' > "$PRIVATE/front.ext"
openssl x509 -req -in "$PRIVATE/front.csr" -CA "$EVID/local-ca.crt" -CAkey "$PRIVATE/ca.key" -CAcreateserial -days 2 \
  -extfile "$PRIVATE/front.ext" -out "$PRIVATE/front.crt" >/dev/null 2>&1

step "Keycloak with PostgreSQL and the facis-ztd realm"
umask 077
[ -f "$PRIVATE/personas.env" ] || printf 'DEMO_OPERATOR_PASSWORD=%s\nDEMO_OBSERVER_PASSWORD=%s\nBDD_OPERATOR_PASSWORD=%s\nBDD_OBSERVER_PASSWORD=%s\nPG_PASSWORD=%s\nKC_ADMIN_PASSWORD=%s\n' \
  "$(openssl rand -hex 18)" "$(openssl rand -hex 18)" "$(openssl rand -hex 18)" "$(openssl rand -hex 18)" "$(openssl rand -hex 18)" "$(openssl rand -hex 18)" > "$PRIVATE/personas.env"
set -a; . "$PRIVATE/personas.env"; set +a
helm template identity deployment/helm/facis-ztd-keycloak --show-only templates/configmap.yaml \
  --set "keycloak.publicUrl=${issuer%/realms/facis-ztd}" --set "ui.origin=$origin" > "$PRIVATE/rendered.yaml"
node scripts/verify-keycloak/realm.cjs "$PRIVATE/rendered.yaml" "$PRIVATE/realm.json"
umask 022
k create ns $idns --dry-run=client -o yaml | k apply -f - >/dev/null
# A fresh database each run: Keycloak imports the realm, with this run's passwords, only into an empty one.
k -n $idns delete deploy postgres keycloak --ignore-not-found --wait >/dev/null
k -n $idns create secret generic kc --from-literal=pg="$PG_PASSWORD" --from-literal=admin="$KC_ADMIN_PASSWORD" \
  --from-file=facis-ztd.json="$PRIVATE/realm.json" --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: postgres, namespace: $idns}
spec:
  selector: {matchLabels: {app: postgres}}
  template:
    metadata: {labels: {app: postgres}}
    spec:
      containers:
        - name: postgres
          image: $POSTGRES_IMAGE
          env: [{name: POSTGRES_DB, value: keycloak}, {name: POSTGRES_USER, value: keycloak}, {name: POSTGRES_PASSWORD, valueFrom: {secretKeyRef: {name: kc, key: pg}}}]
---
apiVersion: v1
kind: Service
metadata: {name: postgres, namespace: $idns}
spec: {selector: {app: postgres}, ports: [{port: 5432}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: keycloak, namespace: $idns}
spec:
  selector: {matchLabels: {app: keycloak}}
  template:
    metadata: {labels: {app: keycloak}}
    spec:
      containers:
        - name: keycloak
          image: $KEYCLOAK_IMAGE
          args: [start-dev, --import-realm, --http-enabled=true, --hostname=${issuer%/realms/facis-ztd}, --proxy-headers=xforwarded]
          env:
            - {name: KC_DB, value: postgres}
            - {name: KC_DB_URL, value: "jdbc:postgresql://postgres:5432/keycloak"}
            - {name: KC_DB_USERNAME, value: keycloak}
            - {name: KC_DB_PASSWORD, valueFrom: {secretKeyRef: {name: kc, key: pg}}}
            - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: admin}
            - {name: KC_BOOTSTRAP_ADMIN_PASSWORD, valueFrom: {secretKeyRef: {name: kc, key: admin}}}
          volumeMounts: [{name: realm, mountPath: /opt/keycloak/data/import, readOnly: true}]
          readinessProbe: {httpGet: {path: /realms/facis-ztd, port: 8080}, periodSeconds: 5}
      volumes: [{name: realm, secret: {secretName: kc, items: [{key: facis-ztd.json, path: facis-ztd.json}]}}]
---
apiVersion: v1
kind: Service
metadata: {name: keycloak, namespace: $idns}
spec: {selector: {app: keycloak}, ports: [{port: 8080}]}
EOF

step "The application ORCE's user directory: the image's /data, then install.mjs apply --initialize"
work=$PRIVATE/orce; rm -rf "$work"; mkdir -p "$work"
docker pull -q --platform linux/amd64 "$ORCE_APP_IMAGE" >/dev/null
echo "application ORCE digest: $(docker image inspect --format '{{index .RepoDigests 0}}' "$ORCE_APP_IMAGE")" >> "$EVID/run.txt"
# The image is linux/amd64 only: the arm64 kind node runs it from the run's registry, by digest, emulated.
docker tag "$ORCE_APP_IMAGE" "$HOST_REG/xfsc-orce:2.0.13" && docker push -q "$HOST_REG/xfsc-orce:2.0.13" >/dev/null
orce_ref="$REG/xfsc-orce@$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$HOST_REG/xfsc-orce:2.0.13" | grep "^$HOST_REG/" | sed 's/.*@//')"
echo "application ORCE as run: $orce_ref" >> "$EVID/run.txt"
cid=$(docker create --platform linux/amd64 "$ORCE_APP_IMAGE")
docker cp -q "$cid:/data" "$work/data"; docker rm "$cid" >/dev/null
# As deployment/docker/orce/Dockerfile: no upstream flows, credentials, sessions, users or runtime key.
( cd "$work/data" && rm -rf flows.json .flows.json.backup flows_cred.json .flows_cred.json.backup .config.runtime.json \
    .config.runtime.json.backup .sessions.json .config.users.json .config.users.json.backup filebrowser settings.js )
jq -n --arg o "$origin" --arg i "$issuer" '{userDir: "/data", flowsFile: "flows.json", origin: $o, issuer: $i}' > "$work/app.json"
# install.mjs initializes an empty user directory only: install there, then add the runtime's own
# modules from the image beside it (the runtime owner's part; nothing the installer wrote is replaced).
mkdir -p "$work/installed"
docker run --rm -v "$work/installed:/data" -v "$root:/repo:ro" -v "$work/app.json:/cfg/app.json:ro" -w /repo "$NODE_IMAGE" \
  node scripts/application/install.mjs apply /cfg/app.json --initialize --runtime-stopped > "$EVID/install-apply.json" 2> "$EVID/install-apply.stderr" \
  || die "install.mjs apply: $(tail -3 "$EVID/install-apply.stderr")"
( cd "$work/data" && find . -type f | while read -r f; do [ ! -e "$work/installed/$f" ] || echo "$f"; done ) > "$EVID/install-overlap.txt"
[ ! -s "$EVID/install-overlap.txt" ] || die "the image's /data has files the installer wrote: $(head -3 "$EVID/install-overlap.txt")"
cp -a "$work/installed/." "$work/data/"
build_id=$(node -e 'const s=require("fs").readFileSync(process.argv[1],"utf8");const m=/FLOW_BUILD_ID = .([0-9a-f]{64})/.exec(s);console.log(m?m[1]:"")' flows/demonstrator/identity-on-start.js)
echo "expected flow build: $build_id" >> "$EVID/run.txt"
docker exec "$node" rm -rf /var/lib/zt74-orce
tar -C "$work" -cf - data | docker exec -i "$node" sh -c 'mkdir -p /var/lib/zt74-orce && tar -C /var/lib/zt74-orce -xf - && chown -R 1000:1000 /var/lib/zt74-orce/data'
# The IONOS settings (httpAdminRoot and httpNodeRoot /dev, functionExternalModules) with a generated admin hash.
admin_hash=$(htpasswd -bnBC 10 "" "$(openssl rand -hex 16)" | tr -d ':\n' | sed 's/^\$2y/$2b/')
cat > "$work/settings.js" <<EOF
module.exports = {
  httpAdminRoot: "/dev",
  httpNodeRoot: "/dev",
  flowFile: "flows.json",
  flowFilePretty: true,
  credentialSecret: process.env.NODE_RED_CREDENTIAL_SECRET,
  uiPort: process.env.PORT || 1880,
  adminAuth: {type: "credentials", users: [{username: "admin", password: "$admin_hash", permissions: "*"}]},
  logging: {console: {level: "info", metrics: false, audit: false}},
  exportGlobalContextKeys: false,
  functionExternalModules: true,
  functionGlobalContext: {},
};
EOF
[ -z "${orce_settings:-}" ] || cat "$orce_settings" >> "$work/settings.js"
sed 's/"\$2[aby]\$[^"]*"/"<generated hash>"/' "$work/settings.js" > "$EVID/orce-settings.js"

step "The TLS front and the application ORCE"
k create ns $app --dry-run=client -o yaml | k apply -f - >/dev/null
# Fresh pods each run: nginx and the ORCE read this run's certificates and user directory at start.
k -n $app delete deploy front orce --ignore-not-found --wait >/dev/null
k -n $app create secret tls front --cert="$PRIVATE/front.crt" --key="$PRIVATE/front.key" --dry-run=client -o yaml | k apply -f - >/dev/null
cat "$EVID/local-ca.crt" ${orce_ca:+"$orce_ca"} > "$PRIVATE/ca-bundle.crt"
k -n $app create configmap local-ca --from-file=ca.crt="$PRIVATE/ca-bundle.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n $app create secret generic if01-feed-ca --from-file=ca.crt="$EVID/bridge-ca.crt" --dry-run=client -o yaml | k apply -f - >/dev/null
k -n $app create secret generic orce-runtime --from-literal=NODE_RED_CREDENTIAL_SECRET="$(openssl rand -hex 24)" \
  --from-file=settings.js="$work/settings.js" --dry-run=client -o yaml | k apply -f - >/dev/null
cat > "$PRIVATE/nginx.conf" <<'EOF'
server {
  listen 8443 ssl; server_name ui.zt74.test;
  ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key; ssl_protocols TLSv1.3;
  location /dev/ { proxy_pass http://orce:1880; proxy_set_header Host $http_host; proxy_set_header X-Forwarded-Proto https;
    proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade";
    proxy_read_timeout 900s; }   # a live reset or run answers only when it ends
  location / { return 404; }
}
server {
  listen 8443 ssl; server_name id.zt74.test;
  ssl_certificate /tls/tls.crt; ssl_certificate_key /tls/tls.key; ssl_protocols TLSv1.3;
  location / { proxy_pass http://keycloak.ztd-identity.svc:8080; proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https; proxy_set_header X-Forwarded-Host $http_host; proxy_set_header X-Forwarded-Port 8443;
    proxy_buffer_size 64k; proxy_buffers 8 64k; }
}
EOF
cp "$PRIVATE/nginx.conf" "$EVID/front-nginx.conf"
k -n $app create configmap front --from-file=default.conf="$PRIVATE/nginx.conf" --dry-run=client -o yaml | k apply -f - >/dev/null
# The ORCE's Service first: nginx exits at start when a name it forwards to does not resolve.
k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Service
metadata: {name: orce, namespace: $app}
spec: {selector: {app.kubernetes.io/name: orce}, ports: [{port: 1880}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: front, namespace: $app}
spec:
  selector: {matchLabels: {app: front}}
  template:
    metadata: {labels: {app: front}}
    spec:
      containers:
        - name: nginx
          image: $FRONT_IMAGE
          volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}, {name: tls, mountPath: /tls}]
      volumes: [{name: conf, configMap: {name: front}}, {name: tls, secret: {secretName: front}}]
---
apiVersion: v1
kind: Service
metadata: {name: front, namespace: $app}
spec: {selector: {app: front}, ports: [{port: 8443}]}
EOF
k -n $app rollout status deploy/front --timeout=180s >/dev/null || die "front"
front_ip=$(k -n $app get svc front -o jsonpath='{.spec.clusterIP}')
k apply -f - >/dev/null <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: orce, namespace: $app}
spec:
  replicas: 1
  strategy: {type: Recreate}
  selector: {matchLabels: {app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}}
  template:
    metadata: {labels: {app.kubernetes.io/name: orce, app.kubernetes.io/instance: orce}}
    spec:
      hostAliases: [{ip: "$front_ip", hostnames: [ui.zt74.test, id.zt74.test]}]
      containers:
        - name: orce
          image: $orce_ref
          env:
            - {name: NODE_RED_CREDENTIAL_SECRET, valueFrom: {secretKeyRef: {name: orce-runtime, key: NODE_RED_CREDENTIAL_SECRET}}}
            - {name: NODE_EXTRA_CA_CERTS, value: /etc/zt74/local-ca/ca.crt}
            - {name: FACIS_IF01_BASE_URL, value: "https://ztd-feed-bridge.$obs.svc:8443"}
            - {name: FACIS_IF01_CA_FILE, value: /etc/ztd/if01-feed/ca.crt}
            - {name: FACIS_IF01_GUARD_RUN_ID, value: "$guard_run"}
            - {name: FACIS_IF01_POLICY_RUN_ID, value: "$policy_run"}
            - {name: FACIS_IF01_PARTICIPANT_RUN_ID, value: "$participant_run"}
${orce_env:-}
          ports: [{containerPort: 1880}]
          volumeMounts:
            - {name: data, mountPath: /data}
            - {name: runtime, mountPath: /data/settings.js, subPath: settings.js, readOnly: true}
            - {name: localca, mountPath: /etc/zt74/local-ca, readOnly: true}
            - {name: feedca, mountPath: /etc/ztd/if01-feed, readOnly: true}
${orce_mounts:-}
      volumes:
        - {name: data, hostPath: {path: /var/lib/zt74-orce/data}}
        - {name: runtime, secret: {secretName: orce-runtime}}
        - {name: localca, configMap: {name: local-ca}}
        - {name: feedca, secret: {secretName: if01-feed-ca, items: [{key: ca.crt, path: ca.crt}]}}
${orce_volumes:-}
EOF
k -n $idns rollout status deploy/keycloak --timeout=600s >/dev/null || die "keycloak"
k -n $app rollout status deploy/orce --timeout=900s >/dev/null || die "orce"
k -n $app get deploy orce -o json | jq '[.spec.template.spec.containers[0].env[] | {(.name): (.value // "<from Secret>")}] | add' > "$EVID/orce-environment.json"

step "Port-forward the front and the startup check (anonymous 401, flow build, nine assets)"
# An earlier run's port-forward can hold the port for a moment after it ends.
port_free() { ! lsof -nP -iTCP:8443 -sTCP:LISTEN >/dev/null 2>&1; }
until_true 30 port_free || die "port 8443 is in use"
kubectl -n $app port-forward svc/front 8443:8443 > "$PRIVATE/port-forward.log" 2>&1 &
pf=$!   # the caller's EXIT trap ends it
sleep 3
until_true 150 curl -sk --resolve ui.zt74.test:8443:127.0.0.1 -o /dev/null -f "$origin/dev/facis-demo/" || die "ORCE not reachable through the front"
curl -sk --resolve ui.zt74.test:8443:127.0.0.1 -D - -o "$EVID/anonymous-session.json" "$origin/dev/ztd/api/session" | tr -d '\r' \
  | grep -iE '^(HTTP|x-facis-flow-build)' > "$EVID/anonymous-session.headers" || true
jq -n --arg o "$origin" --arg i "$issuer" '{userDir: "/data", flowsFile: "flows.json", origin: $o, issuer: $i}' > "$PRIVATE/check.json"
NODE_EXTRA_CA_CERTS="$EVID/local-ca.crt" node -r ./scripts/verify-participant-browser/resolve-local.cjs \
  scripts/application/check-startup.mjs "$PRIVATE/check.json" --timeout-ms=300000 > "$EVID/check-startup.json" 2>&1 \
  || echo "check-startup exit $?" >> "$EVID/check-startup.json"
}
