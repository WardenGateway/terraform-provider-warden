variable "upload_token" {
  description = "The bearer token of the service Warden uploads the issuer's documents to"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Warden PUTs its discovery document and keys to an upload service in front
# of the site that serves the issuer URL.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://oidc.example.com"

  # Short-lived assertions and a new key each day. A cloud may cache the
  # keys five minutes, so each new key is published five minutes before it
  # signs; an old one stays published 32 minutes after it stops, the last
  # assertion's two and a margin of 30.
  assertion_ttl       = "2m"
  key_rotation_period = "24h"
  jwks_cache_ttl      = "5m"
  retired_key_grace   = "30m"

  publisher = {
    type     = "http_put"
    base_url = "https://uploads.internal.example.com/oidc"
  }

  # Sent in the Authorization header, auth_header's default.
  publisher_secret_wo         = "Bearer ${var.upload_token}" # never in the plan or the state
  publisher_secret_wo_version = 1                            # change it to send a new token
}
