terraform {
  required_version = ">= 1.11"

  required_providers {
    warden = {
      source = "wardengateway/warden"
    }
  }
}

# Configured from WARDEN_ADDR and WARDEN_ROLE, signed in at the root: the
# server's global objects and the platform team are managed from there, and
# every other object names team A's namespace. Leave WARDEN_NAMESPACE unset.
# A person signs in with warden login, and the pipeline with its job's ID
# token.
provider "warden" {
  jwt = var.in_pipeline ? {} : null
}
