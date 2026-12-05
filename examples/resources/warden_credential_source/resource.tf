variable "vault_secret_id" {
  description = "The AppRole secret ID Warden first signs in to Vault with"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Vault, keyless, as Warden recommends: Warden signs in for each request with
# an identity token of its own, which Vault's JWT auth method trusts, so the
# source holds no Vault credential and has nothing to rotate.
resource "warden_credential_source" "vault" {
  name = "vault-prod"
  type = "hvault"

  # Each value is a string, written as the type's documentation says.
  config = {
    vault_address = "https://vault.example.com"
    auth_method   = "oidc_federation"
    jwt_role      = "warden"
    audience      = "https://vault.example.com"
  }
}

# AWS, keyless: the source signs in to AWS with Warden's own identity too.
# Each spec names the IAM role it takes. gcp and azure sign in the same way.
resource "warden_credential_source" "aws" {
  name = "aws-data"
  type = "aws"

  config = {
    auth_method = "oidc_federation"
    region      = "eu-west-1"
  }
}

# A partner's OAuth2 server: Warden gets access tokens for its API with the
# client credentials grant. The partner can't trust Warden's identity, so its
# client ID and secret stay in Vault, chained as Warden recommends: for each
# request, Warden reads them with the spec secret_spec names, as the agent
# that asks, and keeps nothing.
resource "warden_credential_spec" "partner_client" {
  name   = "partner-client-in-vault"
  source = warden_credential_source.vault.name

  config = {
    mint_method          = "kv2_read"
    kv2_mount            = "secret"
    secret_path          = "partners/oauth-client"
    subject_token_source = "warden_entity"
  }
}

resource "warden_credential_source" "partner" {
  name = "partner-oauth"
  type = "oauth2"

  config = {
    token_url      = "https://auth.partner.example.com/oauth/token"
    default_scopes = "invoices:read"
    secret_spec    = warden_credential_spec.partner_client.name
  }
}

# The quick start, until Vault trusts Warden's identity: Warden signs in with
# an AppRole and holds its secret ID, which Warden's documentation calls the
# quick start, not the model. Warden rotates the secret ID every day, so from
# the first rotation Vault knows another one: change config_wo_version only
# to send a new one.
resource "warden_credential_source" "vault_approle" {
  name            = "vault-approle"
  type            = "hvault"
  rotation_period = "24h"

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
