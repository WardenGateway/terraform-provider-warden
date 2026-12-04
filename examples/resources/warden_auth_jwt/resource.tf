# GitHub Actions workflows of acme/api sign in with their OIDC token, from
# the main branch only.
resource "warden_auth_jwt" "ci" {
  path            = "ci"
  description     = "GitHub Actions"
  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"
  bound_issuer    = "https://token.actions.githubusercontent.com"
  bound_audiences = ["warden"]
  bound_claims    = jsonencode({ repository = "acme/api", ref = "refs/heads/main" })
  token_ttl       = "15m"
  max_age         = "10m"

  # The claim on the left is published as the fact on the right: group rules
  # name the fact, never the claim.
  facts = { repository = "repo" }
}
