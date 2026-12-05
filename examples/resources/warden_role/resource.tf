variable "anthropic_api_key" {
  type      = string
  sensitive = true
  ephemeral = true
}

# The support agents sign in with their SVIDs.
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# Anthropic's API, through Warden, which adds the API key to each request.
resource "warden_provider_mount" "anthropic" {
  path        = "anthropic"
  type        = "anthropic"
  description = "Claude, for the support agents."

  config = {
    auto_auth_path = warden_auth_spiffe.mesh.mount_path
  }
}

# The API key, kept in Warden on its built-in local source: the quick start,
# so the example stands alone. Warden recommends a keyless anthropic source
# instead, which holds no key but needs Warden's OIDC issuer, set from the
# root with warden_oidc_issuer.
resource "warden_credential_spec" "anthropic" {
  name              = "anthropic-support"
  source            = "local"
  type              = "api_key"
  config_wo         = { api_key = var.anthropic_api_key }
  config_wo_version = 1
}

# What a support agent may call: messages, and the list of models. A
# request's path names the role it runs under; + matches any.
resource "warden_policy" "claude_messages" {
  name   = "claude-messages"
  policy = <<-EOT
    path "anthropic/role/+/gateway/v1/messages" {
      capabilities = ["create"]
    }

    path "anthropic/role/+/gateway/v1/models" {
      capabilities = ["read"]
    }
  EOT
}

# The role a support agent runs under: the policy, the key Warden adds for it,
# and the mount it is for, where discovery offers it to the agents that sign
# in at the mount's auto_auth_path. A group grants it. key_proof_only refuses
# a bearer credential: the agent proves it holds the key of its DPoP-bound
# ticket, or of the client certificate it presents to Warden. On the mesh,
# that is an X.509-SVID over mTLS; a JWT-SVID is a bearer token.
resource "warden_role" "support" {
  name           = "support-agent"
  description    = "Answers customers' questions with Claude."
  policies       = [warden_policy.claude_messages.name]
  cred_spec_name = warden_credential_spec.anthropic.name
  provider_path  = warden_provider_mount.anthropic.mount_path
  key_proof_only = true
  metadata       = { team = "support" }
}
