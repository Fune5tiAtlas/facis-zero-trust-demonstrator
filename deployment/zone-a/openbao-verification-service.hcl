# The verification service on zone A (deployment/helm/verification-service): its own outcome-signing
# transit key, created at first start when missing, then read and signed with. No KV.
# Applied by the OpenBao owner with a periodic orphan token (no default policy) in Secret verification-service-openbao.
path "transit/keys/verification-service-outcome" {
  capabilities = ["read", "update"]  # transit creates a key on update; there is no create operation
}
path "transit/sign/verification-service-outcome" {
  capabilities = ["update"]
}
