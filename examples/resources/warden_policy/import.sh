# A policy is imported by <namespace>//<name>, the namespace relative to the
# provider's. Its type is read from Warden.
terraform import warden_policy.github_ro team-a//github-ro

# In the provider's own namespace, the name alone.
terraform import warden_policy.github_ro github-ro
