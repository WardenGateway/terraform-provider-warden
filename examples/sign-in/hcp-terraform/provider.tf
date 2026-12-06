# HCP Terraform puts the run's token in this variable once the workspace sets
# TFC_WORKLOAD_IDENTITY_AUDIENCE to "warden", one of the mount's
# bound_audiences.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = { token_env = "TFC_WORKLOAD_IDENTITY_TOKEN" }
}
