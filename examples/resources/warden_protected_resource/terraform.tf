terraform {
  required_version = ">= 1.11"

  required_providers {
    warden = {
      source = "wardengateway/warden"
    }
  }
}

# Configured from WARDEN_ADDR and WARDEN_ROLE. The protected resource is
# configured from the root namespace: leave WARDEN_NAMESPACE unset.
provider "warden" {}
