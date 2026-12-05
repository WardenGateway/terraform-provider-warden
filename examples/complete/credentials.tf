# The credentials Warden adds to the agents' calls. No agent holds one.

# GitHub: the source holds only GitHub's address. Each spec mints a token of
# Acme's GitHub App, for an hour, limited to some repositories and rights.
# GitHub sees the App, not the employee the triage agent acts for: per-user
# tokens, which Warden recommends for acting as a person, need an OAuth
# secrets engine in OpenBao or Vault, which this example leaves out.
resource "warden_credential_source" "github" {
  namespace = warden_namespace.team.path
  name      = "github"
  type      = "github"
  config    = { github_url = "https://api.github.com" }
}

resource "warden_credential_spec" "issues" {
  namespace = warden_namespace.team.path
  name      = "github-issues"
  source    = warden_credential_source.github.name

  config = {
    mint_method     = "app"
    app_id          = "123456"
    installation_id = "7891011"
    repositories    = "api,web"
    permissions     = "issues:write,metadata:read"
  }
  config_wo         = { private_key = var.github_app_private_key } # never in the plan or the state
  config_wo_version = 1                                            # change it to send config_wo again
}

# Claude, keyless: the source holds no Anthropic key. The spec exchanges a
# token Warden signs for the calling agent's entity (warden_entity) at
# Anthropic, for a token that acts as one of Acme's service accounts.
# Anthropic trusts Warden's token once the organization registers the OIDC
# issuer, with a federation rule that matches the token.
resource "warden_credential_source" "anthropic" {
  namespace = warden_namespace.team.path
  name      = "anthropic"
  type      = "anthropic"

  config = {
    auth_method     = "oidc_federation"
    organization_id = "0c9d2b8e-5f41-4a7e-9d36-7b2e1f4a8c53"
    audience        = "https://warden.example.com/anthropic" # what the federation rule matches
  }

  # Warden's identity tokens name the issuer: configured first, destroyed
  # last.
  depends_on = [warden_oidc_issuer.this]
}

resource "warden_credential_spec" "claude" {
  namespace = warden_namespace.team.path
  name      = "claude"
  source    = warden_credential_source.anthropic.name

  config = {
    subject_token_source = "warden_entity"
    federation_rule_id   = "fdrl_01AcmeTriageAgent"
    service_account_id   = "svac_01AcmeTriageAgent"
  }
}

# AWS, keyless: the source holds no AWS key. Each spec assumes its IAM role
# with a token Warden signs for the calling agent's entity (warden_entity),
# and serves the keys for an hour at most: an agent no governed entity
# claims gets none. AWS trusts the token once its account names the OIDC
# issuer. The agent's Warden role goes along as the session tag
# warden_role, so each IAM role's trust policy allows sts:TagSession as
# well as sts:AssumeRoleWithWebIdentity.
resource "warden_credential_source" "aws" {
  namespace = warden_namespace.team.path
  name      = "aws"
  type      = "aws"

  config = {
    auth_method = "oidc_federation"
    region      = "eu-west-1"
  }

  # Warden's identity tokens name the issuer: configured first, destroyed
  # last.
  depends_on = [warden_oidc_issuer.this]
}

resource "warden_credential_spec" "deploy" {
  namespace = warden_namespace.team.path
  name      = "deploy"
  source    = warden_credential_source.aws.name
  max_ttl   = "1h"

  config = {
    mint_method          = "sts_assume_role"
    role_arn             = "arn:aws:iam::123456789012:role/deploy"
    subject_token_source = "warden_entity"
  }
}

resource "warden_credential_spec" "warehouse" {
  namespace = warden_namespace.team.path
  name      = "warehouse-read"
  source    = warden_credential_source.aws.name
  max_ttl   = "1h"

  config = {
    mint_method          = "sts_assume_role"
    role_arn             = "arn:aws:iam::123456789012:role/warehouse-read"
    subject_token_source = "warden_entity"
  }
}
