# A complete configuration

One configuration that uses every resource of the provider. Acme's platform
team sets up Warden for team A:

- a triage agent on the service mesh works GitHub issues through GitHub's
  MCP server, for the employee it acts for, and asks Claude;
- the api repository's deploy job and the build machines deploy to AWS;
- a warehouse agent in the cluster reads the warehouse through AWS;
- a GitHub Actions pipeline applies this configuration, after a person's
  first apply.

Every agent is registered: an entity of record, sponsored by the platform
team, claims the identity it signs in with, and team A refuses an agent no
governed entity claims. No agent holds a credential: Warden adds one to
each call. Warden itself stores only the GitHub App's key and the token it
reviews the cluster's agents with: it gets Claude and AWS credentials with
tokens it signs.

The triage agent calls GitHub only with the token of the employee it acts
for, but GitHub sees Acme's App, whose token Warden adds. Per-user GitHub
tokens, which Warden recommends for acting as a person, need an OAuth
secrets engine in OpenBao or Vault, which this example leaves out.

| File | What it holds |
|---|---|
| `server.tf` | The server's global objects, managed from the root: an audit log, the OIDC issuer Anthropic and AWS trust, the protected resource metadata, and the triage agent's skill. |
| `team.tf` | Team A's namespace, its sponsors' built-in policy without handovers, and its identity settings. |
| `sign-in.tf` | How people and agents sign in: the platform team's OIDC mount at the root, and team A's JWT, certificate, Kubernetes and SPIFFE mounts, with the mesh's trust domain. |
| `upstreams.tf` | The provider mounts the agents call: GitHub's MCP server, Claude, and AWS once for each way its callers sign in. |
| `credentials.tf` | The credentials Warden adds: GitHub App tokens, and Claude tokens and AWS keys that it gets with no stored key. |
| `agents.tf` | The agents of record. |
| `groups.tf` | The platform team, a group of the root, and the agents' groups. |
| `access.tf` | Policies and roles. |
| `pipeline.tf` | What admits the pipeline, in the root: its JWT mount, the root's identity settings, its entity, role, policy and group. |
| `workflow.yml` | The pipeline. |
| `outputs.tf` | Who applied it, the subject of each agent's tokens, and the URL of the MCP mount's protected resource document. |

## Running it

A person runs the first apply, and the pipeline the next ones, from the
same state: keep it in a remote backend.

The provider signs in at the root, from `WARDEN_ADDR` and `WARDEN_ROLE`: a
person with their `warden login` session, as `warden-admin`.
The GitHub App's private key and the cluster's reviewer token are
ephemeral variables, never in the plan or the state. The reviewer is a
service account of the cluster bound to `system:auth-delegator`, the only
one: the agents' service accounts need no such binding.

```shell
export TF_VAR_github_app_private_key="$(cat acme-app.pem)"
export TF_VAR_cluster_token_reviewer_jwt="$(kubectl create token warden-token-reviewer -n warden-system --duration=8760h)"
terraform apply
```

Applied as written, it reaches outside Warden:

- the `sso`, `okta`, `ci` and `github` mounts fetch Okta's and GitHub's
  keys at each write;
- the GitHub spec mints a trial token with the App.

Replace the example's addresses and IDs with yours first, except the
Claude spec's federation rule, below. The `okta` mount
binds no audience, so Warden accepts an employee's token only when its
`aud` is the GitHub MCP mount's identifier,
`https://warden.example.com/v1/team-a/github-mcp`. Okta's authorization
server must issue its tokens with that audience.

It also writes over the root's identity settings. If yours aren't the
defaults, copy them to `warden_identity_config.root` in `pipeline.tf` first.

### The pipeline

The pipeline is an agent of record, so it holds no role until a member of
the platform team accepts it, in the root:

```shell
warden login -path=sso
warden identity sponsor accept terraform-runner
```

Then `workflow.yml`, in the `acme/warden-config` repository, applies each
push to `main`. The provider requests the job's ID token, and renews it
during the run. The GitHub App's key and the reviewer token are secrets of
the repository's `production` environment.

Whoever can run a job in that environment controls Warden, every namespace
included. Protect it in GitHub: required reviewers, and only `main` may
deploy to it. Destroy the configuration as a person: the pipeline would cut
its own access half-way.

### Claude

The Claude spec reaches Anthropic only when the triage agent calls: Warden
exchanges a token it signs for the agent's entity for an Anthropic token
that acts as one of the organization's service accounts. Anthropic accepts
the exchange once the organization registers `https://warden.example.com`
as a federation issuer, with a federation rule that names the service
account and matches:

- the audience, `https://warden.example.com/anthropic`;
- the subject, the triage agent's entry in the `agent_subjects` output.

The subject names the triage agent's entity, which the first apply
creates, so the rule comes after it: apply, create the rule with the
subject from `agent_subjects`, set its ID as the Claude spec's
`federation_rule_id`, and apply again. Until then, the triage agent's
calls to Claude fail.

### AWS

The AWS specs reach AWS only when an agent calls: each assumes its IAM role
with a token Warden signs for that agent's entity. AWS accepts the token
once the account trusts Warden's OIDC issuer, through an IAM OIDC identity
provider:

```shell
aws iam create-open-id-connect-provider \
  --url https://warden.example.com \
  --client-id-list sts.amazonaws.com \
  --context-provider '{"SubjectSourceKey": "sub", "SubjectTypeValue": "workload"}'
```

Each IAM role's trust policy allows `sts:AssumeRoleWithWebIdentity` and
`sts:TagSession`: the agent's Warden role goes along as the session tag
`warden_role`. Its condition on `warden.example.com:sub` lists the agents
that may assume the role, by their entries in the `agent_subjects` output.

The context provider turns on trusted identity propagation, which is
optional. Without it, every agent that uses a spec shows in CloudTrail as
the same role session, `warden-<spec>`. With it, AWS keeps the token's
`sub` on the session. The `sub` names the agent's entity, as
`wfe:<namespace id>:<entity id>`: one subject per agent, kept when the
entity is renamed or claims another identity. CloudTrail records it on
the role assumption, and on later calls to the services AWS lists as
supporting it. IAM policies read it as `aws:OriginIdentity/Subject`. Both
IDs are Warden's, so the subject stays well under the 128 characters AWS
allows.

## Accepting the agents

An agent holds no role until its entity is governed, which takes a person:
a member of the sponsor group accepts it. The apply proposes the platform
team as each agent's sponsor. The team is a group of the root, where its
members sign in, as Warden recommends for a sponsor group; each entity
names it with its `namespace_path`. A member signs in at the root and
accepts each agent in team A:

```shell
warden login -path=sso
warden -n team-a identity sponsor read triage-agent
warden -n team-a identity sponsor accept triage-agent
```

Team A's `default-sponsor` lets them read an agent, accept it and suspend
it, but not hand it over to another group. A suspended agent shows in the
next plan, which makes it active again: to keep it stopped, set its
`state` to `"suspended"` in `agents.tf`.

Warden accepts a proposal at once when it comes from a member of the
group, signed in at the group's namespace. So an apply made by a member of
the platform team, signed in at `sso` with a role that may apply it,
governs the agents it registers at once. The first apply creates the `sso`
mount, so its agents wait for a member.

## How it is tested

`TestAccComplete` plans this directory as written on a dev server. It then
applies a copy in which those parts stay inside Warden: the mounts take a
key or the dev server's identity provider, and the GitHub spec is an API
key on the local source. The Claude and AWS specs are applied as written,
since they reach Anthropic and AWS only when an agent calls. The copy's
platform team and its `sso` mount are in the test's namespace, above its
team A, so its pipeline has another sponsor, a group of the root. A
person's session runs the first apply, and the pipeline the next one, with
a JWT: it changes objects in the root and in team A. The copy is then
destroyed, which checks that the references order the creation and the
destruction.
