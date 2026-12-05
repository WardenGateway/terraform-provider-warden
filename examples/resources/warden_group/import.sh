# A group is imported by <namespace>//<name>, the namespace relative to the
# provider's.
terraform import warden_group.support_agents team-a//support-agents

# In the provider's own namespace, the name alone.
terraform import warden_group.support_agents support-agents
