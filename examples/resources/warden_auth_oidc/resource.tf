variable "oidc_client_secret" {
  description = "Warden's client secret at the identity provider"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# People sign in with warden login through the company's identity provider.
resource "warden_auth_oidc" "sso" {
  path                     = "sso"
  oidc_discovery_url       = "https://login.example.com"
  client_id                = "warden"
  client_secret_wo         = var.oidc_client_secret # never in the plan or the state
  client_secret_wo_version = 1                      # change it to send the secret again
  allowed_redirect_uris    = ["http://localhost/oidc/callback"]
  session_ttl              = "8h"

  # Each ID token claim, on the left, is published as the fact on the right:
  # group rules and mfa_options name the fact, never the claim.
  facts = {
    groups = "teams"
    amr    = "auth_methods"
  }

  # Every sign-in needs a second factor, and a new sign-in after an hour.
  mfa_options = {
    require              = { auth_methods = ["mfa", "hwk"] }
    reauthenticate_after = "1h"
  }
}
