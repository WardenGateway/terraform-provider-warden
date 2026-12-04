import {
  to = warden_auth_kubernetes.prod
  identity = {
    path = "k8s"
    # namespace = "team-a", relative to the provider's; left out for its own
  }
}
