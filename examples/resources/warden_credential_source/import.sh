# A credential source is imported by <namespace>//<name>, the namespace
# relative to the provider's. Neither its config nor its secrets are imported:
# the first apply writes the keys the configuration declares, and config_wo
# when config_wo_version is set.
terraform import warden_credential_source.vault team-a//vault-prod

# In the provider's own namespace, the name alone.
terraform import warden_credential_source.vault vault-prod
