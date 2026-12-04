variable "reviewer_jwt" {
  description = "A token of a service account bound to system:auth-delegator"
  type        = string
  sensitive   = true
  ephemeral   = true
}

# Workloads of the prod cluster sign in with their service account token.
resource "warden_auth_kubernetes" "prod" {
  path                          = "k8s"
  kubernetes_host               = "https://10.0.0.1:6443"
  kubernetes_ca_cert            = file("${path.module}/cluster-ca.pem")
  token_reviewer_jwt_wo         = var.reviewer_jwt # never in the plan or the state
  token_reviewer_jwt_wo_version = 2                # change it to send the token again
  bound_audiences               = ["warden"]
  token_ttl                     = "15m"
  facts                         = { service_account_namespace = "team" }
}
