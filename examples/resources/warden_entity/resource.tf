# People sign in with warden login through the company's identity provider,
# whose groups claim is published as the fact "teams". A public client, so
# Warden keeps no secret: warden_auth_oidc shows a confidential one.
resource "warden_auth_oidc" "sso" {
  path                  = "sso"
  oidc_discovery_url    = "https://login.example.com"
  client_id             = "warden"
  client_auth           = "none"
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { groups = "teams" }
}

# The platform team answers for the agent: a sponsor is a virtual group of
# humans, so its rule matches people only.
resource "warden_group" "platform_team" {
  name = "platform-team"
  type = "virtual"
  rules = [
    {
      mount = [warden_auth_oidc.sso.mount_path]
      kind  = ["human"]
      teams = ["platform"]
    },
  ]
}

# The mesh's workloads sign in with their SVIDs.
resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# The reconciler is the agent of record billing-agent. Its SVID is claimed:
# virtual groups no longer grant it roles, and it holds those of the static
# groups that list billing-agent once the entity is governed.
resource "warden_entity" "billing" {
  name        = "billing-agent"
  description = "Reconciles invoices nightly."
  profile     = { purpose = "billing", runtime = "kubernetes" }
  aliases = [
    { mount = warden_auth_spiffe.mesh.mount_path, name = "spiffe://prod.acme.com/billing/reconciler" },
  ]
  # Pending until a member of the platform team accepts it, unless Terraform
  # signed in as one of them.
  sponsor = { group = warden_group.platform_team.name }
}
