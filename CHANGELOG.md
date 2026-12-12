## 0.1.0 (December 12, 2026)

The first release, built on Warden's api v0.23.0. It needs Warden 0.23.0 or later, and Terraform or OpenTofu 1.11 or later.

FEATURES:

* provider: sign in as a person, with the session of `warden login`.
* provider: sign in with a JWT (`jwt`), from a file or an environment variable, through Warden's jwt, kubernetes and spiffe auth methods. A `jwt` that fails is an error: the provider never uses a `warden login` session in its place.
* provider: in GitHub and Forgejo Actions, `jwt = {}` with `WARDEN_ACTIONS_ID_TOKEN_AUDIENCE` set in the workflow makes the provider request the job's ID token and renew it during the run.
* provider: `auth_namespace` names the parent namespace that checks the JWT.
* **New Data Source:** `warden_caller`
* **New Resource:** `warden_audit_device`
* **New Resource:** `warden_auth_cert`
* **New Resource:** `warden_auth_jwt`
* **New Resource:** `warden_auth_kubernetes`
* **New Resource:** `warden_auth_oidc`
* **New Resource:** `warden_auth_spiffe`
* **New Resource:** `warden_builtin_policy`
* **New Resource:** `warden_credential_source`
* **New Resource:** `warden_credential_spec`
* **New Resource:** `warden_entity`
* **New Resource:** `warden_group`
* **New Resource:** `warden_identity_config`
* **New Resource:** `warden_namespace`
* **New Resource:** `warden_oidc_issuer`
* **New Resource:** `warden_policy`
* **New Resource:** `warden_protected_resource`
* **New Resource:** `warden_provider_mount`
* **New Resource:** `warden_role`
* **New Resource:** `warden_skill`
* **New Resource:** `warden_spiffe_trust_domain`

## 0.1.0-rc.1 (December 10, 2026)

A release candidate of 0.1.0, built on Warden's api v0.23.0-rc.1, for trying the provider against Warden 0.23.0-rc.1. It holds everything listed under 0.1.0. Pin it exactly, `version = "0.1.0-rc.1"`: a version constraint never selects a release candidate.
