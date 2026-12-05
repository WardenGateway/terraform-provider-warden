# Warden writes its discovery document and keys to a directory on its host,
# and a job with its own credentials copies them where the issuer URL is
# served: Warden holds no storage credential.
resource "warden_oidc_issuer" "this" {
  issuer_url = "https://oidc.example.com"

  publisher = {
    type = "local_file"
    dir  = "/var/lib/warden/oidc"
  }
}
