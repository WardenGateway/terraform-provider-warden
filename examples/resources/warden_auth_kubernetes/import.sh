# An auth mount is imported by <namespace>//<path>, the namespace relative to
# the provider's and the path with no slash at either end. The reviewer token
# is not imported: the first apply sends it, if the configuration sets
# token_reviewer_jwt_wo_version.
terraform import warden_auth_kubernetes.prod team-a//k8s

# In the provider's own namespace, the path alone.
terraform import warden_auth_kubernetes.prod k8s
