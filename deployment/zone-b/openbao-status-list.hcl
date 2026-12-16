# The status-list service on zone B (deployment/helm/status-list): the demonstrator issuer's transit key,
# then read and signed with; each list's state in KV v2 at status-list/<name>, written create-only by the
# init Job and check-and-set by the server. Zone B holds no root token: the recovery tool's temporary
# administrator (scripts/m3-closeout/openbao_recover.py, run --wstack-presentation) creates the key and
# issues this policy as a periodic orphan token (no default policy) in Secret status-list-openbao. The
# service may not create or change the key: unlike zone A's policy, no update on the key.
path "transit/keys/demonstrator-issuer" {
  capabilities = ["read"]
}
path "transit/sign/demonstrator-issuer" {
  capabilities = ["update"]
}
path "secret/data/status-list/*" {
  capabilities = ["create", "read", "update"]
}
