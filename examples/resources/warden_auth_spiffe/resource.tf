# Workloads of the mesh sign in with their SVIDs. Its trust domains are
# warden_spiffe_trust_domain.
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
  token_ttl       = "15m"
  facts           = { path = "workload" }
}
