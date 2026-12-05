# Who applied this configuration, as Warden sees them.
data "warden_caller" "me" {}

output "applied_by" {
  value = data.warden_caller.me.principal
}

# The subject of the tokens Warden signs for each agent, by its entity:
# what Anthropic's federation rule and the IAM roles' trust policies match.
output "agent_subjects" {
  value = {
    for e in [warden_entity.triage, warden_entity.api_deploy, warden_entity.build_fleet, warden_entity.warehouse] :
    e.name => "wfe:${warden_namespace.team.id}:${e.id}"
  }
}

# Where a client of GitHub's MCP server reads where to sign its user in.
output "github_mcp_metadata_url" {
  value = "${trimsuffix(warden_protected_resource.this.resource_url, "/")}/.well-known/oauth-protected-resource${trimsuffix(warden_provider_mount.github_mcp.mount_url, "/")}"
}
