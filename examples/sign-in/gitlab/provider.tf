provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = {} # the JWT in WARDEN_TOKEN
}
