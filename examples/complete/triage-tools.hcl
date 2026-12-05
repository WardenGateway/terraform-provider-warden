# The GitHub MCP server's tools the triage agent may call: it reads issues
# and comments on them, and never closes, merges or pushes. An MCP policy
# grants nothing alone: it narrows what a capability-based policy grants on
# the path.
path "github-mcp/role/+/gateway*" {
  methods { allowed = ["tools/list", "tools/call"] }
  tools {
    allowed = ["issue_read", "get_*", "list_*", "search_*", "add_issue_comment"]
    denied  = ["issue_write", "delete_*", "merge_*", "push_*", "update_*"]
  }
}
