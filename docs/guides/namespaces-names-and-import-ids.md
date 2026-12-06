---
page_title: "Namespaces, names and import IDs"
description: |-
  How a resource's namespace follows the provider's, how Warden names a mount, and what to pass to terraform import.
---

# Namespaces, names and import IDs

## Namespaces

A resource's `namespace` is relative to the provider's. Left out, it is the provider's own.

```terraform
provider "warden" {
  namespace = "team-a"
}

# In team-a.
resource "warden_policy" "read_models" {
  name   = "read-models"
  policy = file("read-models.hcl")
}

# In team-a/dev.
resource "warden_policy" "read_models_dev" {
  namespace = "dev"
  name      = "read-models"
  policy    = file("read-models.hcl")
}
```

Changing `namespace` replaces the resource. Changing the provider's moves none: Terraform looks for each object in the new namespace, and creates those it doesn't find. The old ones stay in Warden, and Terraform no longer manages them.

These are named from the root instead:

- the provider's `namespace` and `auth_namespace`;
- an entity's `sponsor.namespace`, and the group's `namespace_path`, which gives it;
- `warden_caller`'s `namespace`. Don't pass it to a resource: it would be read as a namespace inside the provider's.

Four resources are global, and need a provider whose namespace is the root: `warden_audit_device`, `warden_oidc_issuer`, `warden_protected_resource` and `warden_skill`. They have no `namespace`.

## Mounts

A mount has two names:

| Attribute | Auth mount | Provider mount | Where it goes |
|---|---|---|---|
| `path` | `ci` | `github` | The mount's own resource, with no slash at either end |
| `mount_path` | `auth/ci/` | `github/` | Everywhere else: a role's `provider_path`, an `auto_auth_path`, an alias's `mount` |

Refer to `mount_path` rather than writing it: Terraform then also creates the mount first. `warden_spiffe_trust_domain` is the exception: its `mount` takes the spiffe mount's `path`.

## Import IDs

An import ID is `<namespace>//<object>`. The namespace is relative to the provider's, as the attribute is. For an object in the provider's own namespace, leave out the namespace and the `//`.

| To import | ID | Example |
|---|---|---|
| A policy, built-in policy, role, group, entity, credential source or credential spec | its name | `team-a//deployer` |
| An auth mount or a provider mount | its `path` | `team-a//databases/pg` |
| A SPIFFE trust domain | the mount's `path`, then its name | `team-a//spiffe/prod.example.org` |
| A namespace's identity config | nothing after the `//` | `team-a//`, or `//` for the provider's own |
| A namespace | its path alone, with no `//` | `team-a/dev` |
| A skill, an audit device | its name or path alone | `deploy-runbook` |
| The OIDC issuer, the protected resource metadata | `//` | `//` |

```shell
terraform import warden_role.deployer team-a//deployer
```

From Terraform 1.12, an `import` block can name the same parts with `identity`, for every resource but the last two:

```terraform
import {
  to = warden_role.deployer
  identity = {
    namespace = "team-a"
    name      = "deployer"
  }
}
```

Warden never returns a secret, so an import can't read one. The next apply sends those your configuration sets, when it also sets their version, such as `config_wo_version`. For an audit device's key, that replaces the device.
