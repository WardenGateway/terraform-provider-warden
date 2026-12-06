variable "in_pipeline" {
  description = "True in the pipeline, which signs in with its JWT. False on a laptop: your warden login session."
  type        = bool
  default     = false
}

# No role here: the workflow sets WARDEN_ROLE, and a session has its own.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  jwt       = var.in_pipeline ? {} : null
}

# Jobs of acme/infra present their GitHub ID token. The audience is the one
# the workflow asks for.
resource "warden_auth_jwt" "github" {
  path            = "github"
  description     = "GitHub Actions jobs of acme/infra"
  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"
  bound_issuer    = "https://token.actions.githubusercontent.com"
  bound_audiences = ["warden"]
  bound_claims    = jsonencode({ repository = "acme/infra" })
  token_ttl       = "15m"
  max_age         = "10m" # for GitHub's tokens, which live for 5 minutes
}

# Outside the providers' paths, team-a checks a JWT at the GitHub mount.
# Without this, it admits none.
resource "warden_identity_config" "this" {
  auto_auth_path = warden_auth_jwt.github.mount_path
}

# The pipeline is an agent of record. It claims the identity of the jobs that
# run in the production environment, and no other job's. The platform team
# answers for it: the sponsorship is accepted at once when one of its members
# runs the first apply.
#
# The alias is the repository's subject prefix, then the environment. Get the
# prefix from GitHub, as it holds the owner's and the repository's IDs:
#   gh api repos/acme/infra/actions/oidc/customization/sub --jq .sub_claim_prefix
resource "warden_entity" "pipeline" {
  name        = "terraform-runner"
  description = "Applies acme/infra's Terraform from GitHub Actions."
  aliases = [
    { mount = warden_auth_jwt.github.mount_path, name = "repo:acme@1234/infra@5678:environment:production" },
  ]
  sponsor = { group = "platform-team" } # the team's group, which exists already
}

# The pipeline manages everything in team-a. Narrow this to give it less.
resource "warden_policy" "pipeline" {
  name   = "manage-team-a"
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
  description   = "acme/infra's Terraform pipeline"
  policies      = [warden_policy.pipeline.name]
  governed_only = true
}

resource "warden_group" "pipelines" {
  name        = "terraform-runners"
  type        = "static"
  description = "Terraform pipelines"
  roles       = [warden_role.pipeline.name]
  members     = [{ entity = warden_entity.pipeline.name }]
}
