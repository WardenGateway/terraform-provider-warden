variable "in_pipeline" {
  description = "True in the pipeline, which signs in with its JWT. False on a laptop: your warden login session."
  type        = bool
  default     = false
}

# No role here: the pipeline sets WARDEN_ROLE, and a session has its own.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  jwt       = var.in_pipeline ? {} : null
}
