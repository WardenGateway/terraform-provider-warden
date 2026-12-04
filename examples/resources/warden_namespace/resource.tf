resource "warden_namespace" "team" {
  path = "team-a"
}

resource "warden_namespace" "dev" {
  path                 = "${warden_namespace.team.path}/dev" # nested: team-a/dev
  enable_builtin_roles = true
  custom_metadata      = { owner = "platform" }
}
