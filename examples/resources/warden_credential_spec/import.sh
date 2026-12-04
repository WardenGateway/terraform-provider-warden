# A credential spec is imported by <namespace>//<name>, the namespace
# relative to the provider's. Neither its config nor its secrets are imported:
# the first apply writes the keys the configuration declares, and config_wo
# when config_wo_version is set.
terraform import warden_credential_spec.partner_api team-a//partner-api

# In the provider's own namespace, the name alone.
terraform import warden_credential_spec.partner_api partner-api
