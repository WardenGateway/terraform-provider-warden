# A provider mount is imported by <namespace>//<path>, the namespace relative
# to the provider's and the path with no slash at either end. Its config is
# not imported: the first apply writes the keys the configuration declares.
terraform import warden_provider_mount.billing team-a//billing

# In the provider's own namespace, the path alone.
terraform import warden_provider_mount.billing billing
