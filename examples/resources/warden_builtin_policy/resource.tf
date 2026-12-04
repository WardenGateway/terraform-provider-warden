resource "warden_namespace" "team" {
  path = "team-a"
}

# Turn discovery off in team-a: the built-in is edited, never deleted.
resource "warden_builtin_policy" "cbp" {
  namespace = warden_namespace.team.path
  name      = "default-cbp"
  policy    = "# Discovery is off here.\n"
}
