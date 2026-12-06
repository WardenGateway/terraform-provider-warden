variable "in_pipeline" {
  description = "True in the pipeline, which signs in with its JWT. False for a person: their warden login session."
  type        = bool
  default     = false
}

variable "github_app_private_key" {
  description = "The PEM private key of Acme's GitHub App, which Warden mints installation tokens with"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "cluster_token_reviewer_jwt" {
  description = "A token of the cluster's reviewer service account, bound to system:auth-delegator, which Warden reviews the agents' tokens with"
  type        = string
  sensitive   = true
  ephemeral   = true
}
