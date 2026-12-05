# Workloads of the mesh sign in with their SVIDs. Each mount below takes
# their credentials when they call it: its auto_auth_path.
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# GitHub's MCP server: agents call its tools through Warden, which adds the
# token and applies their role's MCP policies. Any MCP server that takes a
# bearer token is an mcp mount; mcp_aws serves AWS's, whose requests it
# signs. Agents choose an MCP mount by its description.
resource "warden_provider_mount" "github_mcp" {
  path        = "github-mcp"
  type        = "mcp"
  description = "GitHub's MCP server: issues, pull requests and code."

  # Each value is a string, written as the key's documentation says.
  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    mcp_url        = "https://api.githubcopilot.com/mcp"
    timeout        = "120s" # one tool call
    listen_timeout = "30m"  # one stream of notifications
  }
}

# Anthropic's API: agents call Claude through Warden, which adds the
# credential of the agent's role, so no agent holds one. openai, mistral and
# cohere are configured the same way, each with its own keys.
resource "warden_provider_mount" "anthropic" {
  path        = "anthropic"
  type        = "anthropic"
  description = "Claude, for the support agents."

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    timeout        = "300s"
    # The anthropic-beta values agents may send: one string, comma-separated.
    beta_allowlist = "files-api-2025-04-14,interleaved-thinking-2025-05-14"
  }
}

# Any other HTTP API, through the generic rest type. The other HTTP types
# (github, gitlab, openai, slack, mcp…) take the same keys, with the upstream
# URL under their own key, such as github_url or openai_url.
resource "warden_provider_mount" "billing" {
  path        = "billing"
  type        = "rest"
  description = "The billing service's REST API."

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    base_url       = "https://billing.internal.example.com"
    timeout        = "30s"
    max_body_size  = "1048576"
    # A map, as JSON.
    headers = jsonencode({ "X-Team" = "platform" })
  }
}

# AWS: Warden signs each request with the credentials it mints, and the
# request names the service, so there is no upstream URL. gcp, azure and
# alicloud are configured the same way.
resource "warden_provider_mount" "aws" {
  path        = "aws"
  type        = "aws"
  description = "AWS, for the data team's agents."

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    timeout        = "60s"
    # The host names agents reach Warden at, so an S3 request that puts the
    # bucket in the host name is recognized: a list, as JSON. aws and
    # alicloud only.
    proxy_domains = jsonencode(["warden.example.com"])
  }
}
