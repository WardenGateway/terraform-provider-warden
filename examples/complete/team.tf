# Team A's namespace, and the settings that apply to all of it.
resource "warden_namespace" "team" {
  path = "team-a"
}

# Terraform names each agent's sponsor. A member of the platform team acts
# on team-a's agents under this built-in policy of team-a, though the team
# signs in at the root: they may read an agent, accept it and suspend it,
# but not hand it over to another group, which would change what this
# configuration sets. So the policy loses its handover path. It is edited,
# never deleted.
resource "warden_builtin_policy" "sponsor" {
  namespace = warden_namespace.team.path
  name      = "default-sponsor"
  policy    = <<-EOT
    path "sys/identity/sponsor/+" {
      capabilities = ["read"]
    }

    path "sys/identity/sponsor/+/suspend" {
      capabilities = ["create", "update"]
    }

    path "sys/identity/sponsor/+/accept" {
      capabilities = ["create", "update"]
    }
  EOT
}

# An agent is admitted only as a governed entity of record, on every mount:
# each agent in agents.tf, once a member of the platform team accepts it.
# Outside the providers' paths, as when it operates Warden, a mesh workload
# may present its SVID alone, without signing in first.
resource "warden_identity_config" "this" {
  namespace       = warden_namespace.team.path
  unknown_aliases = "deny"
  auto_auth_path  = warden_auth_spiffe.mesh.mount_path
}
