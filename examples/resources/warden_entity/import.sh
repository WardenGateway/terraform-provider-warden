# An entity is imported by <namespace>//<name>, the namespace relative to the
# provider's.
terraform import warden_entity.billing team-a//billing-agent

# In the provider's own namespace, the name alone.
terraform import warden_entity.billing billing-agent
