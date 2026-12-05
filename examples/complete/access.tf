# Who may do what. A policy grants paths, and a role holds policies and the
# credential Warden adds; the groups in groups.tf grant the roles. A
# request's path names the role it runs under; + matches any.

# The triage agent: GitHub's MCP server, only for the employee it acts for.
# A call without the employee's token is answered 401, with a challenge
# that points the client at the mount's protected resource document.
resource "warden_policy" "triage_github" {
  namespace = warden_namespace.team.path
  name      = "triage-github"
  policy    = <<-EOT
    path "github-mcp/role/+/gateway*" {
      capabilities = ["create", "read", "delete"]
      condition    = "user.present == true"
    }
  EOT
}

resource "warden_policy" "triage_tools" {
  namespace = warden_namespace.team.path
  name      = "triage-tools"
  type      = "mcp"
  policy    = file("${path.module}/triage-tools.hcl")
}

resource "warden_policy" "claude" {
  namespace = warden_namespace.team.path
  name      = "claude-messages"
  policy    = <<-EOT
    path "anthropic/role/+/gateway/v1/messages" {
      capabilities = ["create"]
    }
  EOT
}

# The deploy job and the build machines deploy to AWS, each through its own
# mount, and the warehouse agent reads the warehouse: the IAM role each spec
# assumes decides what each may do there.
resource "warden_policy" "deploy" {
  namespace = warden_namespace.team.path
  name      = "aws-deploy"
  policy    = <<-EOT
    path "aws-ci/role/+/gateway/*" {
      capabilities = ["create", "read", "update", "delete"]
    }

    path "aws-build/role/+/gateway/*" {
      capabilities = ["create", "read", "update", "delete"]
    }
  EOT
}

resource "warden_policy" "warehouse" {
  namespace = warden_namespace.team.path
  name      = "aws-warehouse"
  policy    = <<-EOT
    path "aws-data/role/+/gateway/*" {
      capabilities = ["create", "read", "update", "delete"]
    }
  EOT
}

resource "warden_role" "triage" {
  namespace      = warden_namespace.team.path
  name           = "triage"
  description    = "Triages GitHub issues for an employee."
  policies       = [warden_policy.triage_github.name, warden_policy.triage_tools.name]
  cred_spec_name = warden_credential_spec.issues.name
  provider_path  = warden_provider_mount.github_mcp.mount_path
  skill          = warden_skill.triage.name
}

resource "warden_role" "claude" {
  namespace      = warden_namespace.team.path
  name           = "claude"
  description    = "Asks Claude."
  policies       = [warden_policy.claude.name]
  cred_spec_name = warden_credential_spec.claude.name
  provider_path  = warden_provider_mount.anthropic.mount_path
}

# Used through aws-ci and aws-build. Discovery offers a role through its
# provider_path alone, so it lists this one to the deploy job only: the
# build machines are told the role, in the URL they call.
resource "warden_role" "deployer" {
  namespace      = warden_namespace.team.path
  name           = "deployer"
  description    = "Deploys a release to AWS."
  policies       = [warden_policy.deploy.name]
  cred_spec_name = warden_credential_spec.deploy.name
  provider_path  = warden_provider_mount.aws_ci.mount_path
}

resource "warden_role" "warehouse" {
  namespace      = warden_namespace.team.path
  name           = "warehouse-reader"
  description    = "Reads the warehouse."
  policies       = [warden_policy.warehouse.name]
  cred_spec_name = warden_credential_spec.warehouse.name
  provider_path  = warden_provider_mount.aws_data.mount_path
}
