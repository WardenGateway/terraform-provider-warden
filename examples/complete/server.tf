# The server's global objects: one of each per server, managed from the
# root, for every namespace.

# Every request, from every namespace, is recorded. Warden starts a new file
# each day, and keeps two weeks of them: rotate_size = 0 turns off the
# rotation at 100 MB, which would start more than one file a day.
resource "warden_audit_device" "log" {
  path        = "audit-log"
  type        = "file"
  description = "Every request, kept two weeks."

  config = {
    file_path   = "/var/log/warden/audit.log"
    rotate_size = 0
    max_backups = 14
  }
}

# Warden's own identity, which Anthropic and AWS trust: the anthropic and
# aws sources sign in with it, so Warden holds neither's key. They reach
# Warden at the issuer URL, where it serves its discovery document and keys
# itself. A new signing key each month.
resource "warden_oidc_issuer" "this" {
  issuer_url          = "https://warden.example.com"
  key_rotation_period = "720h"
}

# Tells a client where to sign in the user an agent acts for, for each mount
# that takes one: here, GitHub's MCP server.
resource "warden_protected_resource" "this" {
  resource_url = "https://warden.example.com"
}

# What the triage agent reads to do its work. The role triage names it, so
# an agent that may assume the role finds it through discovery, with the
# troubleshooting skill it requires.
resource "warden_skill" "triage" {
  name        = "github-issue-triage"
  description = "Triage new GitHub issues for an employee, as the role triage."
  category    = "custom"
  body        = file("${path.module}/triage-skill.md")
  requires    = ["troubleshooting"]
}
