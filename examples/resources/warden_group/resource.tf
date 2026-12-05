# The mesh's workloads sign in with their SVIDs. A SPIFFE ID's path, such as
# /support/triage, is published as the fact "workload", beside the built-in
# facts such as "trust_domain".
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
  facts           = { path = "workload" }
}

# Claude, through Warden, for the agents that sign in at the mesh.
resource "warden_provider_mount" "anthropic" {
  path   = "anthropic"
  type   = "anthropic"
  config = { auto_auth_path = warden_auth_spiffe.mesh.mount_path }
}

# The role the agents of record hold: warden_role shows what else a role
# holds.
resource "warden_role" "support" {
  name          = "support-agent"
  description   = "Answers customers' questions with Claude."
  provider_path = warden_provider_mount.anthropic.mount_path
}

# The floor a workload of the mesh holds before it is registered: it may
# list Claude's models, and call nothing that costs.
resource "warden_policy" "list_models" {
  name   = "list-models"
  policy = <<-EOT
    path "anthropic/role/+/gateway/v1/models" {
      capabilities = ["read"]
    }
  EOT
}

resource "warden_role" "catalog" {
  name          = "model-catalog"
  description   = "Lists Claude's models."
  policies      = [warden_policy.list_models.name]
  provider_path = warden_provider_mount.anthropic.mount_path
}

# Every workload under /support/ holds the floor. A virtual group lists no
# members: a caller is one when the facts of its sign-in match a rule. For
# agents, Warden advises keeping it small, since nobody reviews the agents a
# rule matches one by one: the support role goes to the agents of record,
# below.
resource "warden_group" "support_agents" {
  name        = "support-agents"
  type        = "virtual"
  description = "The mesh's support workloads."
  roles       = [warden_role.catalog.name]
  rules = [
    {
      mount    = [warden_auth_spiffe.mesh.mount_path] # every rule names the mounts it trusts
      workload = ["/support/*"]                       # * stops at a slash
    },
  ]
}

# The sales assistants hold the floor too, until the pilot ends: the one in
# prod, and any in staging. A caller that matches either rule is a member; a
# rule matches when every fact it selects has one of the values listed.
resource "warden_group" "sales_pilot" {
  name        = "sales-pilot"
  type        = "virtual"
  roles       = [warden_role.catalog.name]
  valid_until = "2027-06-30T23:59:59Z"
  metadata    = { ticket = "OPS-1234" }
  rules = [
    {
      mount        = [warden_auth_spiffe.mesh.mount_path]
      trust_domain = ["prod.acme.com"]
      workload     = ["/sales/assistant"]
    },
    {
      mount        = [warden_auth_spiffe.mesh.mount_path]
      trust_domain = ["staging.acme.com"]
      workload     = ["/sales/*"]
    },
  ]
}

# Two agents of record: warden_entity shows the sponsor that governs an
# entity, and the native identities it claims.
resource "warden_entity" "triage" {
  name        = "triage-agent"
  description = "Sorts incoming tickets."
}

resource "warden_entity" "translator" {
  name        = "translator-agent"
  description = "Translates customers' messages."
}

# A static group lists entities of its namespace: the translator until its
# trial ends. An agent whose native identity an entity claims holds only the
# roles of the static groups that list the entity, once it is governed.
resource "warden_group" "support_of_record" {
  name  = "support-agents-of-record"
  type  = "static"
  roles = [warden_role.support.name]
  members = [
    { entity = warden_entity.triage.name },
    { entity = warden_entity.translator.name, until = "2028-12-31T23:59:59Z" },
  ]
}
