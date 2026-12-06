# The pipeline that applies this configuration: a GitHub Actions job of
# acme/warden-config, workflow.yml. A person runs the first apply, which
# creates what is in this file. It is all in the root, where the pipeline
# signs in, as this configuration manages the whole server.

# The jobs of acme/warden-config present their GitHub ID token. Team-a's
# mount, ci, is for its agents: a token it admits says nothing here.
resource "warden_auth_jwt" "pipeline" {
  path            = "github"
  description     = "GitHub Actions jobs of acme/warden-config"
  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"
  bound_issuer    = "https://token.actions.githubusercontent.com"
  bound_audiences = ["warden"]
  bound_claims    = jsonencode({ repository = "acme/warden-config" })
  max_age         = "10m" # GitHub's tokens live for 5 minutes
}

# Outside the providers' paths, the root checks a JWT at that mount. Unlike
# team-a, it doesn't deny unknown agents, as it may have some already: the
# pipeline's role asks for a governed entity itself.
resource "warden_identity_config" "root" {
  auto_auth_path = warden_auth_jwt.pipeline.mount_path
}

# The pipeline is an agent of record too: the jobs that run in the production
# environment, and no other job. The alias is the repository's subject
# prefix, which GitHub gives, then the environment:
#   gh api repos/acme/warden-config/actions/oidc/customization/sub --jq .sub_claim_prefix
resource "warden_entity" "pipeline" {
  name        = "terraform-runner"
  description = "Applies acme/warden-config from GitHub Actions."
  aliases = [
    { mount = warden_auth_jwt.pipeline.mount_path, name = "repo:acme@1234/warden-config@5678:environment:production" },
  ]
  sponsor = { group = warden_group.platform_team.name }
}

# A root policy reaches every namespace: the pipeline manages the whole
# server.
resource "warden_policy" "pipeline" {
  name   = "manage-everything"
  policy = <<-EOT
    path "*" {
      capabilities = ["create", "read", "update", "delete", "list", "patch", "scan", "sudo"]
    }
  EOT
}

# The pipeline's own role: Warden's built-in warden-* roles are for people.
# Only a static group that lists a governed entity grants it.
resource "warden_role" "pipeline" {
  name          = "infra-pipeline"
  description   = "Applies Warden's own configuration."
  policies      = [warden_policy.pipeline.name]
  governed_only = true
}

resource "warden_group" "pipelines" {
  name    = "terraform-runners"
  type    = "static"
  roles   = [warden_role.pipeline.name]
  members = [{ entity = warden_entity.pipeline.name }]
}
