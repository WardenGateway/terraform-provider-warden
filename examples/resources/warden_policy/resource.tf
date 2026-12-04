# A capability-based policy, the default type.
resource "warden_policy" "github_ro" {
  name   = "github-ro"
  policy = <<-EOT
    path "github/gateway/*" {
      capabilities = ["read"]
    }
  EOT
}

# An MCP policy, from a file beside the configuration.
resource "warden_policy" "tools" {
  name   = "mcp-readonly"
  type   = "mcp"
  policy = file("${path.module}/mcp-readonly.hcl")
}
