# An auth mount is imported by <namespace>//<path>, the namespace relative to
# the provider's and the path with no slash at either end.
terraform import warden_auth_spiffe.mesh team-a//spiffe

# In the provider's own namespace, the path alone.
terraform import warden_auth_spiffe.mesh spiffe
