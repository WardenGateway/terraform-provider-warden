# A namespace's identity config is imported by <namespace>//, the namespace
# relative to the provider's.
terraform import warden_identity_config.this team-a//

# In the provider's own namespace, // alone.
terraform import warden_identity_config.this //
