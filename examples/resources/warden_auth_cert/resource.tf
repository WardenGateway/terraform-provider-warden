# Workloads sign in with a certificate from the internal CA, named by its
# URI SAN.
resource "warden_auth_cert" "workloads" {
  path              = "workloads"
  description       = "Workloads with a certificate from the internal CA"
  trusted_ca_pem    = file("${path.module}/internal-ca.pem")
  principal_claim   = "uri_san"
  alias_name_source = "uri_san"
  token_ttl         = "15m"
  revocation_mode   = "best_effort"
  facts             = { ou = "team" } # the certificate's OU, published as the fact "team"
}
