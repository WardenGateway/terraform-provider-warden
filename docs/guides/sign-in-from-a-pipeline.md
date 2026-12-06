---
page_title: "Sign in from a pipeline"
description: |-
  Sign Terraform in to Warden with a pipeline's JWT: GitHub Actions, Forgejo Actions, GitLab CI, Kubernetes, HCP Terraform and others.
---

# Sign in from a pipeline

A pipeline has nobody to run `warden login`. It has a JWT from its platform, which says which job it is. With `jwt` in the provider block, the provider presents that JWT on every request, and Warden checks it each time. No secret is stored in the pipeline.

## GitHub Actions

One configuration does both: it tells Warden who the pipeline is, and it is what the pipeline applies.

```terraform
variable "in_pipeline" {
  description = "True in the pipeline, which signs in with its JWT. False on a laptop: your warden login session."
  type        = bool
  default     = false
}

# No role here: the workflow sets WARDEN_ROLE, and a session has its own.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  jwt       = var.in_pipeline ? {} : null
}

# Jobs of acme/infra present their GitHub ID token. The audience is the one
# the workflow asks for.
resource "warden_auth_jwt" "github" {
  path            = "github"
  description     = "GitHub Actions jobs of acme/infra"
  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"
  bound_issuer    = "https://token.actions.githubusercontent.com"
  bound_audiences = ["warden"]
  bound_claims    = jsonencode({ repository = "acme/infra" })
  token_ttl       = "15m"
  max_age         = "10m" # for GitHub's tokens, which live for 5 minutes
}

# Outside the providers' paths, team-a checks a JWT at the GitHub mount.
# Without this, it admits none.
resource "warden_identity_config" "this" {
  auto_auth_path = warden_auth_jwt.github.mount_path
}

# The pipeline is an agent of record. It claims the identity of the jobs that
# run in the production environment, and no other job's. The platform team
# answers for it: the sponsorship is accepted at once when one of its members
# runs the first apply.
#
# The alias is the repository's subject prefix, then the environment. Get the
# prefix from GitHub, as it holds the owner's and the repository's IDs:
#   gh api repos/acme/infra/actions/oidc/customization/sub --jq .sub_claim_prefix
resource "warden_entity" "pipeline" {
  name        = "terraform-runner"
  description = "Applies acme/infra's Terraform from GitHub Actions."
  aliases = [
    { mount = warden_auth_jwt.github.mount_path, name = "repo:acme@1234/infra@5678:environment:production" },
  ]
  sponsor = { group = "platform-team" } # the team's group, which exists already
}

# The pipeline manages everything in team-a. Narrow this to give it less.
resource "warden_policy" "pipeline" {
  name   = "manage-team-a"
  policy = <<-EOT
    path "*" {
      capabilities = ["create", "read", "update", "delete", "list", "patch", "scan", "sudo"]
    }
  EOT
}

# The pipeline's own role: Warden's built-in warden-* roles are for people.
# Only a static group that lists a governed entity grants it.
resource "warden_role" "pipeline" {
  name          = "infra-pipeline"
  description   = "acme/infra's Terraform pipeline"
  policies      = [warden_policy.pipeline.name]
  governed_only = true
}

resource "warden_group" "pipelines" {
  name        = "terraform-runners"
  type        = "static"
  description = "Terraform pipelines"
  roles       = [warden_role.pipeline.name]
  members     = [{ entity = warden_entity.pipeline.name }]
}
```

```yaml
on:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write # lets the job request its ID token

jobs:
  apply:
    runs-on: ubuntu-latest
    environment: production # the entity claims this environment's jobs
    env:
      # The provider requests the job's ID token for this audience, one of the
      # mount's bound_audiences, and a new one before each expires.
      WARDEN_ACTIONS_ID_TOKEN_AUDIENCE: warden
      WARDEN_ROLE: infra-pipeline
      TF_VAR_in_pipeline: "true"
    steps:
      - uses: actions/checkout@v7
      - uses: hashicorp/setup-terraform@v4
      - run: terraform init
      - run: terraform apply -auto-approve
```

1. **A person runs the first apply**, signed in with `warden login`. Warden admits no pipeline until the mount, the entity and the group exist.
2. **The pipeline runs the next ones**, from the same state: keep it in a remote backend. The provider requests the job's ID token, which lives for about 5 minutes, and requests a new one before it expires.

The entity's alias must be the token's subject, exactly. A repository created, renamed or transferred after July 15, 2026 has numeric IDs in it, as above. An older one has none, unless it opted in: `repo:acme/infra:environment:production`. The command in the configuration prints the right prefix for yours.

~> **Whoever can run a job in that environment controls `team-a` in Warden.** Protect the environment in GitHub: required reviewers, and the branches that may deploy to it. The pipeline's role has no credential spec, so it can't call an upstream itself. But the pipeline writes roles and groups, so it can grant itself a role that can.

To give the pipeline less, narrow its policy, and move what admits it (the mount, the entity, the role, its policy and the group) to a configuration that only people apply. A pipeline that can write groups can grant itself any role.

When a parent namespace admits the pipeline, name it with `auth_namespace`: `auth_namespace = "/"` for the root. Without it, the provider's own `namespace` checks the JWT.

## Other platforms: what changes

The sections below show the provider block, and what changes in Warden: the mount and the entity's alias. Leave `max_age` out of the mount there. It suits GitHub's short tokens only: elsewhere one token serves a long run, and Warden would refuse it once it is older than `max_age`.

## Forgejo Actions

The GitHub configuration and workflow work on Forgejo, with these differences:

- The workflow or the job sets `enable-openid-connect: true`, in place of `permissions`.
- The mount's `bound_issuer` is `https://forgejo.example.com/api/actions`, and its `jwks_url` is `https://forgejo.example.com/api/actions/.well-known/keys`.
- The token names the branch, not an environment. Since Forgejo 16, its subject also holds numeric IDs, for a repository that enabled Actions after the upgrade: the entity's alias is then `repo:acme-1/infra-1:ref:refs/heads/main`.
- Forgejo must be served over https.

## GitLab CI

```terraform
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = {} # the JWT in WARDEN_TOKEN
}
```

```yaml
apply:
  image:
    name: hashicorp/terraform:1.14
    entrypoint: [""]
  environment: production
  id_tokens:
    WARDEN_TOKEN:
      aud: warden # one of the mount's bound_audiences
  script:
    - terraform init
    - terraform apply -auto-approve
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
```

The token lives as long as the job's timeout, so it outlasts the run.

In Warden, the mount's `bound_issuer` is `https://gitlab.com`, or your instance's URL, and its `jwks_url` is that URL followed by `/oauth/discovery/keys`. Its `bound_claims` name the project: `jsonencode({ project_path = "acme/infra" })`. The entity's alias is `project_path:acme/infra:ref_type:branch:ref:main`.

## Kubernetes

For a tool that runs Terraform in the cluster, such as Atlantis or tofu-controller. The pod mounts a service account token made for Warden. That token names the pod's service account, so everything the tool runs has the same access.

On a GitHub or GitLab runner hosted in Kubernetes, use the platform's token instead: it names the job.

```terraform
# The kubelet writes the pod's token to the file, and replaces it before it
# expires: the provider follows.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = { token_file = "/var/run/secrets/tokens/warden" }
}
```

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: terraform
  namespace: ci
spec:
  serviceAccountName: terraform
  containers:
    - name: terraform
      image: hashicorp/terraform:1.14
      args: ["apply", "-auto-approve"]
      volumeMounts:
        - name: warden-token
          mountPath: /var/run/secrets/tokens
          readOnly: true
  volumes:
    - name: warden-token
      projected:
        sources:
          - serviceAccountToken:
              path: warden
              audience: warden # one of the mount's bound_audiences
              expirationSeconds: 3600
```

In Warden, the mount is a [`warden_auth_kubernetes`](../resources/auth_kubernetes.md). The entity's alias is `system:serviceaccount:ci:terraform`.

A SPIFFE workload does the same with a JWT-SVID: a helper, such as SPIFFE Helper, writes it to the file that `token_file` names. The mount is a [`warden_auth_spiffe`](../resources/auth_spiffe.md), and the alias is the SPIFFE ID.

## HCP Terraform

```terraform
# HCP Terraform puts the run's token in this variable once the workspace sets
# TFC_WORKLOAD_IDENTITY_AUDIENCE to "warden", one of the mount's
# bound_audiences.
provider "warden" {
  address   = "https://warden.example.com"
  namespace = "team-a"
  role      = "infra-pipeline"
  jwt       = { token_env = "TFC_WORKLOAD_IDENTITY_TOKEN" }
}
```

The token lives as long as the plan or the apply may last.

In Warden, the mount's `bound_issuer` is `https://app.terraform.io`, and its `jwks_url` is `https://app.terraform.io/.well-known/jwks`. Its `bound_claims` name the workspace: `jsonencode({ terraform_organization_name = "acme", terraform_workspace_name = "production" })`. A run's subject ends with its phase, so the entity claims two aliases: `organization:acme:project:infra:workspace:production:run_phase:plan`, and the same with `apply`.

## Any other platform

The provider works with any platform that gives a job a JWT. Put it in `WARDEN_TOKEN` with `jwt = {}`, name its variable with `token_env`, or name its file with `token_file`.

| Platform | How |
|---|---|
| CircleCI | `export WARDEN_TOKEN=$(circleci run oidc get --v3 --aud warden)` in the step that runs Terraform, and `jwt = {}` |
| Bitbucket Pipelines | `oidc` with `audiences: [warden]` on the step, and `jwt = { token_env = "BITBUCKET_STEP_OIDC_TOKEN" }` |
| Buildkite | `export WARDEN_TOKEN=$(buildkite-agent oidc request-token --audience warden --lifetime 3600)` in the step that runs Terraform, and `jwt = {}` |

A token in a variable is not renewed during the run: it must live longer than the run. When a step writes the token to a file instead, keep the file out of the workspace and the artifacts, and readable by its owner only.

## What to know

- **A JWT proves no key.** Whoever holds it can use it until it expires. A role with `key_proof_only` can't be used from a pipeline.
- **A `jwt` that fails is an error.** The provider never uses a `warden login` session in its place.
- **Use a role of the pipeline's own.** Warden's built-in `warden-*` roles are for people, and an upgrade can change what they allow.
- **A pipeline accepts no sponsorship.** An entity that a pipeline creates stays pending until a member of its sponsor group accepts it.
- **A pipeline can cut its own access.** When its configuration changes what admits it, the change applies to its next request. A person repairs it from their own session.
