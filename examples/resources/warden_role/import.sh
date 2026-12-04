# A role is imported by <namespace>//<name>, the namespace relative to the
# provider's.
terraform import warden_role.support team-a//support-agent

# In the provider's own namespace, the name alone.
terraform import warden_role.support support-agent
