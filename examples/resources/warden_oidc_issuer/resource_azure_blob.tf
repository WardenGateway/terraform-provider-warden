variable "publisher_client_secret" {
  description = "The client secret of the service principal Warden writes the issuer's documents as"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Warden writes its discovery document and keys to the $web container of a
# storage account, whose static website is the issuer URL.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://exampleoidcissuer.z6.web.core.windows.net"

  publisher = {
    type         = "azure_blob"
    account_name = "exampleoidcissuer"
    container    = "$web"

    # The service principal, a Storage Blob Data Contributor on the
    # container, and the ID of its client secret.
    tenant_id = "6f1c2a4e-8d3b-4c5a-9e7f-0a1b2c3d4e5f"
    client_id = "3b9d7e21-5c4f-4a8b-b6d2-9e8f7a6b5c4d"
    secret_id = "c47a1e9b-2d6f-4b3c-8a5e-1f0d9c8b7a6e"

    # Every 90 days, Warden adds a client secret to the app registration and
    # deletes the one secret_id names: the app may manage its own
    # credentials (Application.ReadWrite.OwnedBy, as its owner).
    rotation_period = "2160h"
  }

  # Sent once: after the first rotation, Warden holds a secret this
  # configuration doesn't know. Changing secret_id sends a new pair.
  publisher_secret_wo = var.publisher_client_secret # never in the plan or the state
}
