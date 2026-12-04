# The GitHub MCP server's read tools only. An MCP policy grants nothing:
# it narrows what a capability-based policy grants on the path.
path "github/gateway/*" {
  tools {
    allowed = ["get_*", "list_*", "search_*"]
  }
}
