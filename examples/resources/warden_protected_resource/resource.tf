# Clients reach Warden at https://warden.example.com. For each mount that
# takes the user an agent acts for, Warden tells them where to sign that
# user in.
resource "warden_protected_resource" "this" {
  resource_url = "https://warden.example.com"
}

# Agents sign in with their SVIDs.
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# Employees sign in at Okta. The mount binds no audience: an employee's
# token must name the mount it is for, by the identifier its document gives.
resource "warden_auth_jwt" "employees" {
  path               = "okta"
  description        = "Okta, for employees"
  entity_kind        = "human"
  oidc_discovery_url = "https://acme.okta.com/oauth2/default"
}

# Agents call GitHub's MCP server for an employee. A client that gets a 401
# reads the mount's document, at
# https://warden.example.com/.well-known/oauth-protected-resource/v1/github-mcp:
# it names the mount's identifier, https://warden.example.com/v1/github-mcp,
# and Okta as where to sign the employee in.
resource "warden_provider_mount" "github_mcp" {
  path        = "github-mcp"
  type        = "mcp"
  description = "GitHub's MCP server, for an employee"

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
    user_auth_path = warden_auth_jwt.employees.mount_path
    mcp_url        = "https://api.githubcopilot.com/mcp"
  }
}
