variable "partner_api_key" {
  description = "The partner's API key, which Warden adds to the agents' requests"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# AWS, keyless: the source signs in to AWS with Warden's own identity.
resource "warden_credential_source" "aws" {
  name = "aws-data"
  type = "aws"

  config = {
    auth_method = "oidc_federation"
    region      = "eu-west-1"
  }
}

# Short-lived AWS keys for an IAM role: Warden assumes the role for the
# agents, and serves the keys for an hour at most. A keyless spec names whose
# identity it federates: here the entity of the agent that asks, which the
# role's trust policy matches by its subject. The type, aws_access_keys, is
# inferred from the source and mint_method.
resource "warden_credential_spec" "data_reader" {
  name    = "data-reader"
  source  = warden_credential_source.aws.name
  min_ttl = "15m"
  max_ttl = "1h"

  config = {
    mint_method          = "sts_assume_role"
    role_arn             = "arn:aws:iam::123456789012:role/warehouse-read"
    subject_token_source = "warden_entity"
  }
}

# The quick start: a partner's API key, which Warden holds itself on the
# built-in local source and adds to the agents' requests, so no agent holds
# it. Warden's documentation calls a stored secret the quick start, not the
# model: the billing key below stays in Vault instead.
resource "warden_credential_spec" "partner_api" {
  name              = "partner-api"
  source            = "local" # every namespace's built-in source
  type              = "api_key"
  config_wo         = { api_key = var.partner_api_key } # never in the plan or the state
  config_wo_version = 1                                 # change it to send config_wo again
}

# Credential chaining: the billing service's API key stays in Vault, where it
# already lives. Warden signs in to Vault for each request with an identity
# token of its own, reads the key, adds it to the agent's request and keeps
# nothing: neither the key nor a Vault credential is stored in Warden.
resource "warden_credential_source" "vault" {
  name = "vault-keyless"
  type = "hvault"

  config = {
    vault_address = "https://vault.example.com"
    auth_method   = "oidc_federation"
    jwt_role      = "warden"
    audience      = "https://vault.example.com"
  }
}

# The producer: the secret at partners/billing in Vault's KV mount, read as
# the entity of the agent that asks, the same whichever identity the agent
# signs in with. Its type, key_value, is inferred.
resource "warden_credential_spec" "billing_key_in_vault" {
  name   = "billing-key-in-vault"
  source = warden_credential_source.vault.name

  config = {
    mint_method          = "kv2_read"
    kv2_mount            = "secret"
    secret_path          = "partners/billing"
    subject_token_source = "warden_entity"
  }
}

resource "warden_credential_source" "billing" {
  name   = "billing-api"
  type   = "apikey"
  config = { api_url = "https://api.billing.example.com" }
}

# The consumer: an API key spec that holds no key. The key is the token field
# of the producer's secret, cached for each agent for five minutes.
resource "warden_credential_spec" "billing" {
  name   = "billing"
  source = warden_credential_source.billing.name

  config = {
    secret_spec      = warden_credential_spec.billing_key_in_vault.name
    secret_field     = "token"
    secret_cache_ttl = "5m"
  }
}

# Templating on claims: one spec, a different secret for each caller. Each
# engineer keeps in Vault a GitLab token for each agent they work with,
# scoped to what they let that agent do. The username of the user the agent
# acts for, and the agent's entity, pick the path when the credential is
# issued. Under warden_entity the agent is its entity, so its only claim is
# {{agent.entity_id}}; a user's claim is usable once listed in
# assertion_user_claims. The agent's folder is named by its subject,
# wfe:<namespace id>:<entity id>, the one its assertions carry as sub. The
# namespace ID is written out, since no claim carries it: root is the root
# namespace's, and a warden_namespace's id is another's. A missing claim, a
# request with no user, or an agent no active entity claims fails: there is
# no shared token to fall back to.
resource "warden_credential_spec" "gitlab_pat_per_engineer" {
  name   = "gitlab-pat-per-engineer"
  source = warden_credential_source.vault.name

  config = {
    mint_method           = "kv2_read"
    kv2_mount             = "secret"
    secret_path           = "gitlab/engineers/{{user.username}}/agents/wfe:root:{{agent.entity_id}}"
    subject_token_source  = "warden_entity"
    assertion_user_claims = "username"
  }
}

# GitLab, with no token of its own: the source signs in with the engineer's
# token, fetched through the spec above, so GitLab creates each token with that
# engineer's rights, and its audit log names them.
resource "warden_credential_source" "gitlab" {
  name = "gitlab"
  type = "gitlab"

  config = {
    gitlab_address = "https://gitlab.example.com"
    secret_spec    = warden_credential_spec.gitlab_pat_per_engineer.name
    secret_field   = "pat"
  }
}

# Read-only tokens for one project, valid a day. A source that fetches its
# token can't revoke what it issues, so each token expires on its own.
resource "warden_credential_spec" "gitlab_ro" {
  name   = "gitlab-ro"
  source = warden_credential_source.gitlab.name

  config = {
    mint_method  = "project_access_token"
    project_id   = "42"
    token_name   = "warden-ro"
    access_level = "20" # reporter
    scopes       = "read_repository"
    ttl          = "24h"
  }
}

# Warden's client at the company's identity provider: its client ID and
# private key, in one secret in Vault.
resource "warden_credential_spec" "crossapp_client" {
  name   = "crossapp-client-in-vault"
  source = warden_credential_source.vault.name

  config = {
    mint_method          = "kv2_read"
    kv2_mount            = "secret"
    secret_path          = "warden/idp-client"
    subject_token_source = "warden_entity"
  }
}

# ID-JAG (cross-app access): two legs in one mint. Warden exchanges the
# agent's own identity token at the company's identity provider for an
# ID-JAG, then redeems it at the file service's authorization server for an
# access token. It signs in to both with a client assertion, signed with the
# key secret_spec reads from Vault, as Warden recommends: the source holds
# neither the key nor the client ID.
resource "warden_credential_source" "crossapp" {
  name = "files-crossapp"
  type = "token_exchange"

  config = {
    grant              = "id_jag"
    token_url          = "https://idp.example.com/oauth2/v1/token"
    resource_token_url = "https://auth.files.example.com/oauth2/token"
    client_auth        = "private_key_jwt"
    secret_spec        = warden_credential_spec.crossapp_client.name
  }
}

# Access tokens for the file service, issued for the agent that asks:
# audience binds the ID-JAG to the file service's authorization server, and
# scope and resources narrow the final token. Its type, oauth_bearer_token,
# is inferred.
resource "warden_credential_spec" "files" {
  name   = "files-read"
  source = warden_credential_source.crossapp.name

  config = {
    subject_token_source = "agent_identity"
    audience             = "https://auth.files.example.com"
    scope                = "files:read"
    resources            = "https://files.example.com"
  }
}
