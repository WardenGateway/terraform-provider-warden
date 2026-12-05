variable "publisher_secret_access_key" {
  description = "The secret access key Warden writes the issuer's documents to the bucket with"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# The OIDC issuer is global: one per server, whatever the namespace of the
# workloads it signs for. This provider configuration has no namespace.

# Warden isn't reachable from the internet: it copies its discovery document
# and keys to a bucket, which a CDN serves at the issuer URL. AWS, GCP and
# Azure fetch them there to verify the assertions Warden signs.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://oidc.example.com"

  # A new signing key each month, published to the bucket a minute
  # (jwks_cache_ttl) before it signs. The old key stays published until the
  # last assertion it signed has expired, and an hour more.
  key_rotation_period = "720h"

  publisher = {
    type          = "s3"
    bucket        = "example-oidc-issuer"
    region        = "eu-west-1"
    access_key_id = "AKIAIOSFODNN7EXAMPLE"
  }

  # The access key's secret: changing access_key_id sends it again.
  publisher_secret_wo         = var.publisher_secret_access_key # never in the plan or the state
  publisher_secret_wo_version = 1                               # change it to send a new secret
}
