import {
  to = warden_spiffe_trust_domain.prod
  identity = {
    mount = "spiffe"
    name  = "prod.example.org"
    # namespace = "team-a", relative to the provider's; left out for its own
  }
}
