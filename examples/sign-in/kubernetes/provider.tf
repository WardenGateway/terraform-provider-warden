# The kubelet writes the pod's token to the file, and replaces it before it
# expires: the provider follows.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = { token_file = "/var/run/secrets/tokens/warden" }
}
