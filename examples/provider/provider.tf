# Sign in first, for this address and namespace:
#   WARDEN_ADDR=https://warden.example.com warden login -namespace=team-a
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "warden-admin"
}
