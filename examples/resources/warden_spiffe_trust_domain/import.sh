# A trust domain is imported by <namespace>//<mount>/<name>, the namespace
# relative to the provider's and the mount's path with no slash at either
# end. The bundle is not imported: the first apply writes it.
terraform import warden_spiffe_trust_domain.prod team-a//spiffe/prod.example.org

# In the provider's own namespace, the mount and the name alone.
terraform import warden_spiffe_trust_domain.prod spiffe/prod.example.org
