variable "vault_secret_id" {
  description = "The AppRole secret ID Warden first signs in to Vault with"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "partner_client_secret" {
  description = "The client secret of Warden's client at the partner's OAuth2 server"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Vault: Warden signs in with an AppRole, and its specs read secrets and
# dynamic credentials there. Warden rotates the secret ID every day, so from
# the first rotation Vault knows another one: change config_wo_version only
# to send a new one.
resource "warden_credential_source" "vault" {
  name            = "vault-prod"
  type            = "hvault"
  rotation_period = "24h"

  # Each value is a string, written as the type's documentation says.
  config = {
    vault_address = "https://vault.example.com"
    auth_method   = "approle"
    approle_mount = "warden-approle"
    role_name     = "warden"
    role_id       = "9f2c6b1e-4d3a-4c8e-9b7f-2a1d5e6c8b90"
  }
  config_wo         = { secret_id = var.vault_secret_id } # never in the plan or the state
  config_wo_version = 1                                   # change it to send config_wo again
}

# AWS, keyless: Warden signs in with an identity token of its own (OIDC
# federation), so the source holds no secret and has nothing to rotate. Each
# spec names the IAM role it takes. gcp and azure sign in the same way.
resource "warden_credential_source" "aws" {
  name = "aws-data"
  type = "aws"

  config = {
    auth_method = "oidc_federation"
    region      = "eu-west-1"
  }
}

# A partner's OAuth2 server: Warden gets access tokens for its API with the
# client credentials grant, and agents never hold the client secret.
resource "warden_credential_source" "partner" {
  name = "partner-oauth"
  type = "oauth2"

  config = {
    token_url      = "https://auth.partner.example.com/oauth/token"
    client_id      = "warden-gateway"
    client_auth    = "client_secret_basic"
    default_scopes = "invoices:read"
  }
  config_wo         = { client_secret = var.partner_client_secret }
  config_wo_version = 1
}
