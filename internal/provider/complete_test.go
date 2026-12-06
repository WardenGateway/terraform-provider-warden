package provider_test

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/acctest"
	"github.com/WardenGateway/terraform-provider-warden/internal/diags"
	"github.com/hashicorp/terraform-plugin-testing/config"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// offlineCopy copies the directory at src to a new one, and rewrites its
// files with edits, a file's name to a function of its content. It fails
// the test when an edit doesn't apply.
func offlineCopy(t *testing.T, src string, edits map[string]func(string) string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if edit, ok := edits[rel]; ok {
			b = []byte(edit(string(b)))
			delete(edits, rel)
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatalf("copying %s: %v", src, err)
	}
	for f := range edits {
		t.Fatalf("%s has no file %s", src, f)
	}
	return dst
}

// replaceBlock replaces the block of resource typ.name in src with block,
// failing the test unless src has one.
func replaceBlock(t *testing.T, src, typ, name, block string) string {
	t.Helper()
	rx := regexp.MustCompile(fmt.Sprintf(`(?ms)^resource %q %q \{\n.*?^\}\n`, typ, name))
	if n := len(rx.FindAllString(src, -1)); n != 1 {
		t.Fatalf("the example has %d %s.%s blocks, want 1", n, typ, name)
	}
	return rx.ReplaceAllLiteralString(src, block)
}

// replaceOnce replaces old in src with with, failing the test unless src
// has it once.
func replaceOnce(t *testing.T, src, old, with string) string {
	t.Helper()
	if n := strings.Count(src, old); n != 1 {
		t.Fatalf("the example has %q %d times, want once", old, n)
	}
	return strings.Replace(src, old, with, 1)
}

// onlyUpdates checks that a plan updates the resources at these addresses,
// and changes no other.
type onlyUpdates []string

func (want onlyUpdates) CheckPlan(_ context.Context, req plancheck.CheckPlanRequest, resp *plancheck.CheckPlanResponse) {
	var got []string
	for _, rc := range req.Plan.ResourceChanges {
		switch {
		case rc.Change.Actions.NoOp(), rc.Change.Actions.Read():
		case rc.Change.Actions.Update():
			got = append(got, rc.Address)
		default:
			got = append(got, fmt.Sprintf("%s %v", rc.Address, rc.Change.Actions))
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
		resp.Error = fmt.Errorf("the plan changes %v, want updates of %v", got, []string(want))
	}
}

// ownRootPipeline claims for the test what the complete example's pipeline.tf
// creates in the root, which no test owns: it deletes it now, and again when
// the test ends, however it ends.
func ownRootPipeline(t *testing.T) {
	t.Helper()
	acctest.SkipUnlessAcc(t)
	// Signed in now: the test's context is canceled before cleanup runs.
	sys := acctest.Client(t).Sys()
	deleteAll := func(ctx context.Context) {
		_, config := sys.ResetIdentityConfigWithContext(ctx)
		_, group := sys.DeleteGroupWithContext(ctx, "terraform-runners", "static", "", true)
		_, entity := sys.DeleteEntityWithContext(ctx, "terraform-runner", "", true)
		_, role := sys.DeleteRoleWithContext(ctx, "infra-pipeline", "")
		policy := sys.DeletePolicyWithContext(ctx, "manage-everything")
		mount := sys.DisableAuthWithContext(ctx, "github")
		for _, err := range []error{config, group, entity, role, policy, mount} {
			if err != nil && !diags.NotFound(err) {
				t.Errorf("cleaning up the root: %v", err)
			}
		}
	}
	deleteAll(t.Context())
	t.Cleanup(func() { deleteAll(context.WithoutCancel(t.Context())) })
}

// The complete example: every resource, in one configuration. It is planned
// as written. Its Okta and GitHub mounts would fetch keys at each config
// write, and its GitHub spec would mint a trial token: in the copy that is
// applied, the mounts take a key or the dev server's identity provider, and
// the GitHub spec is an API key on the local source. The Claude and AWS
// specs are applied as written: they reach Anthropic and AWS only when an
// agent calls, and Warden refuses one that doesn't say whose identity it
// federates. The copy's platform team and its sso mount are in the test's
// namespace, its team-a below it, and its audit log in a temporary
// directory. Its pipeline is in the root, as written, with the dev server's
// own group as its sponsor: a person applies the copy, then the pipeline
// does, with its job's ID token. Applied, then destroyed, it checks that the
// references order both.
func TestAccComplete(t *testing.T) {
	parent := acctest.Namespace(t)
	ownOIDCIssuer(t)
	ownProtectedResource(t)
	ownSkills(t, "github-issue-triage")
	ownAuditDevices(t, "audit-log")
	ownRootPipeline(t)
	team := parent + "/team-a"
	logDir := auditLogDir(t)
	key := jwtKeyFile(t)

	issuer := acctest.NewJWTIssuer(t)
	pipelineKey := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(pipelineKey, []byte(issuer.PublicKey(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	const githubKeys = `  jwks_url        = "https://token.actions.githubusercontent.com/.well-known/jwks"` + "\n"

	example := acctest.ExamplePath(t, "complete")
	offline := offlineCopy(t, example, map[string]func(string) string{
		"team.tf": func(s string) string {
			return replaceOnce(t, s, `path = "team-a"`, fmt.Sprintf("path = %q", team))
		},
		"server.tf": func(s string) string {
			return replaceOnce(t, s, `"/var/log/warden/audit.log"`, fmt.Sprintf("%q", logDir+"/audit.log"))
		},
		"sign-in.tf": func(s string) string {
			s = replaceBlock(t, s, "warden_auth_oidc", "sso", fmt.Sprintf(`resource "warden_auth_oidc" "sso" {
  namespace             = %q
  path                  = "sso"
  oidc_discovery_url    = %q
  client_id             = "warden-acc"
  client_auth           = "none"
  supported_algs        = ["ES256"]
  allowed_redirect_uris = ["http://localhost/oidc/callback"]
  facts                 = { groups = "teams" }
}
`, parent, devIssuer(t)))
			s = replaceOnce(t, s, `  oidc_discovery_url = "https://acme.okta.com/oauth2/default"`+"\n",
				fmt.Sprintf("  jwt_validation_pubkeys = [file(%q)]\n", key)+
					`  bound_issuer = "https://acme.okta.com/oauth2/default"`+"\n")
			return replaceOnce(t, s, githubKeys, fmt.Sprintf("  jwt_validation_pubkeys = [file(%q)]\n", key))
		},
		"pipeline.tf": func(s string) string {
			s = replaceOnce(t, s, githubKeys, fmt.Sprintf("  jwt_validation_pubkeys = [file(%q)]\n", pipelineKey))
			return replaceOnce(t, s, `{ group = warden_group.platform_team.name }`, `{ group = "dev-admins" }`)
		},
		"groups.tf": func(s string) string {
			return replaceOnce(t, s, `resource "warden_group" "platform_team" {`+"\n",
				fmt.Sprintf(`resource "warden_group" "platform_team" {`+"\n"+`  namespace = %q`+"\n", parent))
		},
		"credentials.tf": func(s string) string {
			return replaceBlock(t, s, "warden_credential_spec", "issues", `resource "warden_credential_spec" "issues" {
  namespace         = warden_namespace.team.path
  name              = "github-issues"
  source            = "local"
  type              = "api_key"
  config_wo         = { api_key = "offline-key" }
  config_wo_version = 1
}
`)
		},
	})

	// What the pipeline applies next: a change in the root and one in team-a.
	changed := offlineCopy(t, offline, map[string]func(string) string{
		"server.tf": func(s string) string {
			return replaceOnce(t, s, `"Triage new GitHub issues for an employee, as the role triage."`, `"By the pipeline."`)
		},
		"access.tf": func(s string) string { return replaceOnce(t, s, `"Reads the warehouse."`, `"By the pipeline."`) },
	})

	vars := config.Variables{
		"github_app_private_key":     config.StringVariable("example-private-key"),
		"cluster_token_reviewer_jwt": config.StringVariable("example-reviewer-token"),
	}
	pipelineVars := maps.Clone(vars)
	pipelineVars["in_pipeline"] = config.BoolVariable(true)
	const subject = "repo:acme@1234/warden-config@5678:environment:production"
	runner := acctest.NewActionsRunner(t, issuer, 5*time.Minute)
	runner.SetClaims(map[string]any{
		"iss": "https://token.actions.githubusercontent.com", "repository": "acme/warden-config", "sub": subject,
	})
	person := acctest.Env("WARDEN_SESSION_DIR", "WARDEN_ROLE", actionsAudience)
	job := maps.Clone(runner.Env)
	maps.Copy(job, map[string]string{
		"WARDEN_SESSION_DIR": acctest.EmptySessionDir(t), "WARDEN_ROLE": "infra-pipeline", actionsAudience: "warden",
	})
	const url = "https://warden.example.com"
	mount := "/v1/" + team + "/github-mcp"
	sys := acctest.Client(t).Sys()
	ctx := context.Background()
	logged := func(*terraform.State) error {
		info, err := os.Stat(logDir + "/audit.log")
		if err != nil {
			return err
		}
		if info.Size() == 0 {
			return fmt.Errorf("the audit log is empty")
		}
		return nil
	}
	// Each agent's subject is what Warden puts in the tokens it signs for the
	// agent's entity: wfe:, then the IDs of the namespace and the entity.
	subjects := func(s *terraform.State) error {
		ns, err := sys.GetNamespaceWithContext(ctx, team)
		if err != nil {
			return err
		}
		out, ok := s.RootModule().Outputs["agent_subjects"]
		if !ok {
			return fmt.Errorf("no agent_subjects output")
		}
		got, ok := out.Value.(map[string]any)
		if !ok {
			return fmt.Errorf("agent_subjects is %T, want a map", out.Value)
		}
		names := []string{"triage-agent", "api-deploy", "build-fleet", "warehouse-agent"}
		if len(got) != len(names) {
			return fmt.Errorf("agent_subjects = %v, want one subject for each of %v", got, names)
		}
		teamSys := acctest.ClientIn(t, team).Sys()
		for _, name := range names {
			e, err := teamSys.ReadEntityWithContext(ctx, name)
			if err != nil {
				return err
			}
			if want := "wfe:" + ns.ID + ":" + e.ID; got[name] != want {
				return fmt.Errorf("agent_subjects[%q] = %v, want %q", name, got[name], want)
			}
		}
		return nil
	}
	// Each agent is offered to the platform team, in the namespace above
	// team-a: pending, since the test's session is no member.
	sponsored := func(*terraform.State) error {
		teamSys := acctest.ClientIn(t, team).Sys()
		for _, name := range []string{"triage-agent", "api-deploy", "build-fleet", "warehouse-agent"} {
			e, err := teamSys.ReadEntityWithContext(ctx, name)
			if err != nil {
				return err
			}
			p := e.PendingSponsor
			if e.Sponsor != nil || p == nil || p.Group != "platform-team" || strings.Trim(p.Namespace, "/") != parent {
				return fmt.Errorf("entity %s has sponsor %+v and pending sponsor %+v, want platform-team of %s pending",
					name, e.Sponsor, p, parent)
			}
		}
		return nil
	}

	// The example's own terraform and provider blocks name the provider: it
	// is given to each step, as plugin-testing requires.
	resource.Test(t, resource.TestCase{
		PreCheck: func() { acctest.PreCheckSession(t) },
		CheckDestroy: func(s *terraform.State) error {
			_, err := sys.GetNamespaceWithContext(ctx, team)
			if err := acctest.Gone("namespace "+team, err); err != nil {
				return err
			}
			_, err = sys.ReadSkillWithContext(ctx, "github-issue-triage")
			if err := acctest.Gone("skill github-issue-triage", err); err != nil {
				return err
			}
			_, err = sys.AuditInfoWithContext(ctx, "audit-log")
			if err := acctest.Gone("audit device audit-log", err); err != nil {
				return err
			}
			issuer, err := sys.ReadOIDCIssuerConfigWithContext(ctx)
			if err != nil {
				return err
			}
			if issuer.Enabled {
				return fmt.Errorf("the OIDC issuer is still enabled")
			}
			return protectedResourceIs(t, prmCleared)(s)
		},
		Steps: []resource.TestStep{
			{
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				ConfigDirectory:          config.StaticDirectory(example),
				ConfigVariables:          vars,
				PlanOnly:                 true,
				ExpectNonEmptyPlan:       true,
			},
			{
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				ConfigDirectory:          config.StaticDirectory(offline),
				ConfigVariables:          vars,
				// The sponsor's namespace is the platform team's
				// namespace_path, known at plan.
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					plancheck.ExpectKnownValue("warden_entity.triage",
						tfjsonpath.New("sponsor").AtMapKey("namespace"), knownvalue.StringExact(parent)),
				}},
				Check: resource.ComposeTestCheckFunc(
					oidcIssuerIs(t, issuerSettings{
						Enabled: true, IssuerURL: url, AssertionTTL: 5 * time.Minute,
						KeyRotationPeriod: 720 * time.Hour, JWKSCacheTTL: time.Minute, RetiredKeyGrace: time.Hour,
						Publisher: map[string]string{"type": "none"},
					}),
					// The document Warden serves for GitHub's MCP mount names
					// the employees' mount's issuer, and the output its URL.
					servesDocument(t, mount, &prmDocument{
						Resource:               url + mount,
						AuthorizationServers:   []string{"https://acme.okta.com/oauth2/default"},
						BearerMethodsSupported: []string{"header"},
						ResourceName:           "GitHub's MCP server: issues, for an employee",
					}, 3600),
					resource.TestCheckOutput("github_mcp_metadata_url",
						url+"/.well-known/oauth-protected-resource"+mount),
					subjects,
					sponsored,
					logged,
				),
			},
			{
				PreConfig:                withEnv(t, job),
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				ConfigDirectory:          config.StaticDirectory(changed),
				ConfigVariables:          pipelineVars,
				ConfigPlanChecks: resource.ConfigPlanChecks{PreApply: []plancheck.PlanCheck{
					onlyUpdates{"warden_skill.triage", "warden_role.warehouse"},
				}},
				Check: resource.TestCheckOutput("applied_by", subject),
			},
			// A person again, who destroys it: the pipeline would cut its own
			// access half-way.
			{
				PreConfig:                withEnv(t, person),
				ProtoV6ProviderFactories: acctest.ProtoV6ProviderFactories,
				ConfigDirectory:          config.StaticDirectory(changed),
				ConfigVariables:          vars,
			},
		},
	})
}
