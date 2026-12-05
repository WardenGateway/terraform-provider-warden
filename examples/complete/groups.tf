# Who is in which group. A virtual group's members are the callers whose
# sign-in matches a rule; a static group lists its members.

# The platform team: whoever Okta puts in its platform group. It is a group
# of the root, where its members sign in, as Warden recommends for a
# sponsor group, and it sponsors the agents of team-a, below it.
resource "warden_group" "platform_team" {
  name = "platform-team"
  type = "virtual"
  rules = [
    {
      mount = [warden_auth_oidc.sso.mount_path]
      kind  = ["human"]
      teams = ["platform"]
    },
  ]
}

# The agents' groups: each lists entities of agents.tf, and grants them the
# roles of access.tf once they are governed.
resource "warden_group" "triage_agents" {
  namespace = warden_namespace.team.path
  name      = "triage-agents"
  type      = "static"
  roles     = [warden_role.triage.name, warden_role.claude.name]
  members   = [{ entity = warden_entity.triage.name }]
}

resource "warden_group" "deployers" {
  namespace = warden_namespace.team.path
  name      = "deployers"
  type      = "static"
  roles     = [warden_role.deployer.name]
  members = [
    { entity = warden_entity.api_deploy.name },
    { entity = warden_entity.build_fleet.name },
  ]
}

resource "warden_group" "data_agents" {
  namespace = warden_namespace.team.path
  name      = "data-agents"
  type      = "static"
  roles     = [warden_role.warehouse.name]
  members   = [{ entity = warden_entity.warehouse.name }]
}
