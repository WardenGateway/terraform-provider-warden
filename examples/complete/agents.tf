# The agents of record. Every agent is registered: an entity claims the
# native identity it signs in with, and the platform team, its sponsor,
# answers for it. The team is a group of the root, so each sponsor names
# its namespace from the root, as namespace_path gives it. A claimed
# identity holds only the roles of the static groups that list its entity,
# in groups.tf, and only once the entity is governed: each is pending until
# a member of the platform team accepts it.

# The triage agent, by its SVID.
resource "warden_entity" "triage" {
  namespace   = warden_namespace.team.path
  name        = "triage-agent"
  description = "Triages GitHub issues for the employees."
  aliases = [
    { mount = warden_auth_spiffe.mesh.mount_path, name = "spiffe://prod.acme.com/support/triage" },
  ]
  sponsor = {
    group     = warden_group.platform_team.name
    namespace = warden_group.platform_team.namespace_path
  }
}

# The api repository's deploy job, by the token GitHub Actions gives a job
# on its main branch. The name holds the IDs of the owner and the repository,
# as pipeline.tf says.
resource "warden_entity" "api_deploy" {
  namespace   = warden_namespace.team.path
  name        = "api-deploy"
  description = "Deploys the api service from its main branch."
  aliases = [
    { mount = warden_auth_jwt.ci.mount_path, name = "repo:acme@1234/api@9012:ref:refs/heads/main" },
  ]
  sponsor = {
    group     = warden_group.platform_team.name
    namespace = warden_group.platform_team.namespace_path
  }
}

# The build machines, one deployment: their certificates share one name.
resource "warden_entity" "build_fleet" {
  namespace   = warden_namespace.team.path
  name        = "build-fleet"
  description = "Builds the services' releases and deploys them."
  aliases = [
    { mount = warden_auth_cert.builders.mount_path, name = "build.acme.internal" },
  ]
  sponsor = {
    group     = warden_group.platform_team.name
    namespace = warden_group.platform_team.namespace_path
  }
}

# The warehouse agent, by its service account in the cluster's data
# namespace.
resource "warden_entity" "warehouse" {
  namespace   = warden_namespace.team.path
  name        = "warehouse-agent"
  description = "Answers questions from the warehouse."
  aliases = [
    { mount = warden_auth_kubernetes.cluster.mount_path, name = "system:serviceaccount:data:warehouse-agent" },
  ]
  sponsor = {
    group     = warden_group.platform_team.name
    namespace = warden_group.platform_team.namespace_path
  }
}
