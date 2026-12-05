# Warden is reachable from the internet at the issuer URL: it serves its
# discovery document and keys itself, at /.well-known/openid-configuration
# and /oidc/jwks, and needs no publisher.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://warden.example.com"
}
