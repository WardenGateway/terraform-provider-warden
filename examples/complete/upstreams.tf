# The APIs team-a's agents call through Warden, which adds a credential to
# each call. An agent presents its own credential, of the auth mount the
# provider mount's auto_auth_path names; a person may present the ticket of
# warden login instead.

# GitHub's MCP server, for the employee the triage agent acts for: the
# agent presents its SVID, and the employee's Okta token rides
# Authorization. A client with no user token reads where to get one in the
# mount's protected resource document, whose URL the github_mcp_metadata_url
# output gives:
#   https://warden.example.com/.well-known/oauth-protected-resource/v1/team-a/github-mcp
resource "warden_provider_mount" "github_mcp" {
  namespace   = warden_namespace.team.path
  path        = "github-mcp"
  type        = "mcp"
  description = "GitHub's MCP server: issues, for an employee"

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    user_auth_path = warden_auth_jwt.employees.mount_path
    mcp_url        = "https://api.githubcopilot.com/mcp"
  }
}

# Claude, for the triage agent.
resource "warden_provider_mount" "anthropic" {
  namespace   = warden_namespace.team.path
  path        = "anthropic"
  type        = "anthropic"
  description = "Claude, for the triage agent"

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
  }
}

# AWS, once for each way its callers sign in: a provider mount admits only
# the callers of the auth mount its auto_auth_path names, each with the
# credential it holds. The deploy job presents its GitHub Actions token, the
# build machines their certificate, and the warehouse agent its service
# account token.
resource "warden_provider_mount" "aws_ci" {
  namespace   = warden_namespace.team.path
  path        = "aws-ci"
  type        = "aws"
  description = "AWS, for GitHub Actions jobs"

  config = {
    auto_auth_path = warden_auth_jwt.ci.mount_path
  }
}

resource "warden_provider_mount" "aws_build" {
  namespace   = warden_namespace.team.path
  path        = "aws-build"
  type        = "aws"
  description = "AWS, for the build machines"

  config = {
    auto_auth_path = warden_auth_cert.builders.mount_path
  }
}

resource "warden_provider_mount" "aws_data" {
  namespace   = warden_namespace.team.path
  path        = "aws-data"
  type        = "aws"
  description = "AWS, for the cluster's data agents"

  config = {
    auto_auth_path = warden_auth_kubernetes.cluster.mount_path
  }
}
