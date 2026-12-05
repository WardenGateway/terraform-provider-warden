terraform {
  required_version = ">= 1.11"

  required_providers {
    warden = {
      source = "wardengateway/warden"
    }
  }
}

# Configured from WARDEN_ADDR, WARDEN_NAMESPACE and WARDEN_ROLE.
provider "warden" {}
