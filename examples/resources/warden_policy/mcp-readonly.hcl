# The GitHub MCP server's read tools only. An MCP policy grants nothing:
# it narrows what a capability-based policy grants on the path. A pattern
# may end with *, nowhere else, so the *_read tools are named:
# mark_all_notifications_read is a write.
path "github/gateway/*" {
  tools {
    allowed = ["get_*", "list_*", "search_*", "issue_read", "pull_request_read"]
  }
}
