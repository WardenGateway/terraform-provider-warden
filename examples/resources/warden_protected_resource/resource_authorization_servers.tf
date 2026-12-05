# Clients reach Okta through a proxy, at another address than Warden does:
# every document names that one, in place of each mount's own issuer. They
# link to the page that tells people how to set up a client, and clients
# cache them for 15 minutes.
resource "warden_protected_resource" "this" {
  resource_url           = "https://warden.example.com"
  authorization_servers  = ["https://login.example.com/oauth2/default"]
  resource_documentation = "https://docs.example.com/warden/mcp"
  cache_ttl              = "15m"
}
