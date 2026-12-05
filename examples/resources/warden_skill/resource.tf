# Skills are global: agents in every namespace read them. This provider
# configuration has no namespace.

# The runbook sends agents to Warden's own troubleshooting skill when a call
# is refused.
resource "warden_skill" "runbook" {
  name        = "deploy-runbook"
  description = "Ship a release of a service through Warden, as the role deployer."
  category    = "custom"
  body        = file("${path.module}/deploy-runbook.md")
  requires    = ["troubleshooting"]
}
