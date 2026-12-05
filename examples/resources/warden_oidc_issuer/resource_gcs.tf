variable "publisher_service_account_key" {
  description = "The JSON key of the service account Warden writes the issuer's documents with"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Warden writes its discovery document and keys to a public Cloud Storage
# bucket, under the warden/ prefix: the issuer URL is that folder's address,
# so no other server is needed.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://storage.googleapis.com/example-oidc-issuer/warden"

  publisher = {
    type   = "gcs"
    bucket = "example-oidc-issuer"
    prefix = "warden"

    # Each month, Warden creates a key for the service account and deletes
    # the old one: the account may manage its own keys
    # (roles/iam.serviceAccountKeyAdmin on itself).
    rotation_period = "720h"
  }

  # Sent once, with no version to send it again: after the first rotation,
  # the key in the variable is deleted.
  publisher_secret_wo = var.publisher_service_account_key # never in the plan or the state
}
