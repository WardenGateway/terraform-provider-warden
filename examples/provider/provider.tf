# Sign in first, for this address and namespace:
#   WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "warden-admin"
}

# Lets a role list Claude's models through Warden, and nothing else.
resource "warden_policy" "list_models" {
  name   = "list-models"
  policy = <<-EOT
    path "anthropic/role/+/gateway/v1/models" {
      capabilities = ["read"]
    }
  EOT
}
