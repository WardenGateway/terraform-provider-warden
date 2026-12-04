# An auth mount is imported by <namespace>//<path>, the namespace relative to
# the provider's and the path with no slash at either end. The client secret
# and the private key are not imported: the first apply sends them, if the
# configuration sets their _wo_version.
terraform import warden_auth_oidc.sso team-a//sso

# In the provider's own namespace, the path alone.
terraform import warden_auth_oidc.sso sso
