# How people and agents sign in. The platform team signs in at the root,
# and its sign-in publishes its Okta groups as a fact, which a group's rule
# matches. Employees and agents sign in to team-a, and an agent's sign-in
# proves its native identity, which its entity claims in agents.tf.

# The platform team signs in with warden login, at Okta, in the root: its
# group sponsors team-a's agents from there, and a member acts on them with
# -n team-a. A public client, so Warden keeps no secret. Okta's groups claim
# is published as the fact "teams".
resource "warden_auth_oidc" "sso" {
  path                  = "sso"
  oidc_discovery_url    = "https://acme.okta.com"
  client_id             = "warden"
  client_auth           = "none"
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { groups = "teams" }
}

# The employees an agent acts for, with an access token from Okta's
# authorization server. The mount binds no audience: an employee's token
# must name the mount it is for, by the identifier the mount's protected
# resource document gives. So Okta's authorization server must issue its
# tokens for the GitHub MCP mount: its audience is
#   https://warden.example.com/v1/team-a/github-mcp
# and Warden refuses a token whose aud is anything else.
resource "warden_auth_jwt" "employees" {
  namespace          = warden_namespace.team.path
  path               = "okta"
  description        = "Okta, for employees"
  entity_kind        = "human"
  oidc_discovery_url = "https://acme.okta.com/oauth2/default"
}

# GitHub Actions jobs, with their OIDC token. A job's native identity is the
# token's sub, which names its repository and branch.
resource "warden_auth_jwt" "ci" {
  namespace       = warden_namespace.team.path
  path            = "ci"
  description     = "GitHub Actions"
  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"
  bound_issuer    = "https://token.actions.githubusercontent.com"
  bound_audiences = ["warden"]
}

# Build machines, with a certificate from the internal CA. A machine's
# native identity is its certificate's CN.
resource "warden_auth_cert" "builders" {
  namespace      = warden_namespace.team.path
  path           = "builders"
  trusted_ca_pem = file("${path.module}/internal-ca.pem")
}

# The cluster's agents, with their service account token. Warden reviews
# each token with the reviewer's: an agent's token can then be for Warden
# alone, useless on the cluster, and only the reviewer's service account is
# bound to system:auth-delegator. Change token_reviewer_jwt_wo_version when
# the reviewer's token is rotated. An agent's native identity is its service
# account, as system:serviceaccount:<namespace>:<name>.
resource "warden_auth_kubernetes" "cluster" {
  namespace                     = warden_namespace.team.path
  path                          = "k8s"
  kubernetes_host               = "https://10.0.0.1:6443"
  kubernetes_ca_cert            = file("${path.module}/cluster-ca.pem")
  token_reviewer_jwt_wo         = var.cluster_token_reviewer_jwt
  token_reviewer_jwt_wo_version = 1
  bound_audiences               = ["warden"]
}

# The mesh's workloads, with their SVIDs, checked against the prod trust
# domain's bundle.
resource "warden_auth_spiffe" "mesh" {
  namespace       = warden_namespace.team.path
  path            = "spiffe"
  bound_audiences = ["warden"]
}

resource "warden_spiffe_trust_domain" "prod" {
  namespace  = warden_namespace.team.path
  mount      = warden_auth_spiffe.mesh.path
  name       = "prod.acme.com"
  bundle_pem = file("${path.module}/mesh-bundle.pem")
}
