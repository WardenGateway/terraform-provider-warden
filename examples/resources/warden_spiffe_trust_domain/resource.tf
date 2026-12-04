resource "warden_auth_spiffe" "mesh" {
  path            = "spiffe"
  bound_audiences = ["warden"]
}

# A static trust domain: Warden checks its SVIDs against the bundle written
# here.
resource "warden_spiffe_trust_domain" "prod" {
  mount      = warden_auth_spiffe.mesh.path
  name       = "prod.example.org"
  bundle_pem = file("${path.module}/prod-bundle.pem")
}
