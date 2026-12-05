resource "warden_namespace" "team" {
  path = "team-a"
}

# The mesh's workloads present their SVIDs.
resource "warden_auth_spiffe" "mesh" {
  namespace       = warden_namespace.team.path
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# Build machines sign in with a certificate from the internal CA. None of
# them is an entity of record yet.
resource "warden_auth_cert" "builders" {
  namespace      = warden_namespace.team.path
  path           = "builders"
  trusted_ca_pem = file("${path.module}/internal-ca.pem")
}

# In team-a, an agent is admitted only as a governed entity of record, except
# the build machines, for now. Outside the providers' paths, as when it
# operates Warden, a workload may present its SVID alone, without signing in
# first.
resource "warden_identity_config" "this" {
  namespace       = warden_namespace.team.path
  unknown_aliases = "deny"
  exempt_mounts   = [warden_auth_cert.builders.mount_path]
  auto_auth_path  = warden_auth_spiffe.mesh.mount_path
}
