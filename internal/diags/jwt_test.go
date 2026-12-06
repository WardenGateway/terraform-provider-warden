package diags

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

const pipeline = "repo:acme/infra:environment:production"

var (
	jwtExp       = time.Date(2026, 12, 3, 10, 42, 0, 0, time.UTC)
	tokenFile    = wardenclient.TokenSource{Kind: wardenclient.TokenFile, Name: "/run/ci/warden-token", Attr: "jwt.token_file"}
	tokenEnv     = wardenclient.TokenSource{Kind: wardenclient.TokenVariable, Name: "TFC_WORKLOAD_IDENTITY_TOKEN", Attr: "jwt.token_env"}
	wardenToken  = wardenclient.TokenSource{Kind: wardenclient.TokenVariable, Name: "WARDEN_TOKEN"}
	actions      = wardenclient.TokenSource{Kind: wardenclient.TokenActions, Name: "runner.example.com"}
	notAssumable = `role "infra-pipeline" is not assumable through auth/github/: no group grants it to this caller`
)

func jwtSignIn() wardenclient.SignInInfo {
	return wardenclient.SignInInfo{
		Method:    "jwt",
		Address:   addr,
		Namespace: "team-a/dev",
		Credential: wardenclient.Credential{
			Type:      "jwt",
			Namespace: "team-a",
			SkipFloor: true,
			Claims: wardenclient.Claims{
				Issuer:    "https://token.actions.githubusercontent.com",
				Subject:   pipeline,
				Audience:  []string{"warden"},
				IssuedAt:  jwtExp.Add(-5 * time.Minute),
				ExpiresAt: jwtExp,
			},
		},
	}
}

func jwtRuntime() *call { return &call{role: "infra-pipeline", signIn: jwtSignIn()} }

// jwtConnectErr is what stopped Configure. With msgs, a management path
// answered status with them.
func jwtConnectErr(kind wardenclient.ConnectErrorKind, status int, msgs ...string) *wardenclient.ConnectError {
	e := &wardenclient.ConnectError{
		Kind: kind, Step: wardenclient.StepSelf, SignIn: jwtSignIn(),
		Role: "infra-pipeline", Principal: pipeline, CredentialNamespace: "team-a",
	}
	if len(msgs) > 0 {
		e.Step = wardenclient.StepIdentityConfig
		e.Err = respErr("GET", e.Step, status, nil, msgs...)
	}
	return e
}

func edited(e *wardenclient.ConnectError, edit func(*wardenclient.ConnectError)) *wardenclient.ConnectError {
	edit(e)
	return e
}

func TestDescribeJWT(t *testing.T) {
	const updating = "Updating warden_role.deploy"
	groupAdvice := "\n\nA group of namespace team-a grants a pipeline its role: a static group that lists its entity, or a " +
		"virtual group whose rule matches what the mount verified."

	tests := []struct {
		name    string
		c       *call
		action  string
		err     error
		summary string
		detail  string
	}{
		// Before any request.
		{
			name: "a missing file",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTFileUnreadable, Source: tokenFile,
				Err: &fs.PathError{Op: "stat", Path: "/run/ci/warden-token", Err: syscall.ENOENT}},
			summary: "The JWT can't be read",
			detail: "jwt.token_file: stat /run/ci/warden-token: no such file or directory. The pipeline writes its ID " +
				"token there before Terraform runs. To sign in with your own session instead, leave jwt unset, for " +
				"example by making it null from a variable.",
		},
		{
			name:    "an empty file",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTFileEmpty, Source: tokenFile},
			summary: "The JWT file is empty",
			detail: "jwt.token_file: /run/ci/warden-token holds no token. Check that the step that writes it ran, and " +
				"succeeded, before Terraform.",
		},
		{
			name:    "jwt = {} with WARDEN_TOKEN unset",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTVariableUnset, Source: wardenToken},
			summary: "No JWT in the environment",
			detail: "jwt = {} takes the JWT from the environment, and neither variable is set: WARDEN_TOKEN, which holds " +
				"a token, or WARDEN_ACTIONS_ID_TOKEN_AUDIENCE, which makes the provider request the job's ID token in " +
				"GitHub or Forgejo Actions. Set one in the step that runs Terraform, or name a file with jwt.token_file.",
		},
		{
			name:    "two sources in the environment",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTTwoSources, Source: wardenToken},
			summary: "Two sources for the JWT",
			detail: "jwt = {} takes the JWT from the environment, and two variables name one: WARDEN_TOKEN holds a token, " +
				"and WARDEN_ACTIONS_ID_TOKEN_AUDIENCE makes the provider request one from the Actions runner. The " +
				"provider does not choose between them. Unset one for the step that runs Terraform.",
		},
		{
			name:    "two sources, one in the configuration",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTTwoSources, Source: tokenFile},
			summary: "Two sources for the JWT",
			detail: "jwt.token_file names /run/ci/warden-token, and WARDEN_ACTIONS_ID_TOKEN_AUDIENCE makes the provider " +
				"request the JWT from the Actions runner. The provider does not choose between them. Unset the variable " +
				"for the step that runs Terraform, or write jwt = {}.",
		},
		{
			name: "a job that can't request a token",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTActionsUnset, Source: wardenclient.TokenSource{Kind: wardenclient.TokenActions},
				Variable: "ACTIONS_ID_TOKEN_REQUEST_URL"},
			summary: "This job can't request an ID token",
			detail: "WARDEN_ACTIONS_ID_TOKEN_AUDIENCE is set, and ACTIONS_ID_TOKEN_REQUEST_URL is unset. The runner sets it " +
				"only in a job that may request the token. In GitHub Actions, the job needs:\n\n    permissions:\n" +
				"      id-token: write\n\nIn Forgejo Actions:\n\n    enable-openid-connect: true\n\nOutside such a job, unset WARDEN_ACTIONS_ID_TOKEN_AUDIENCE.",
		},
		{
			name:    "the runner's address is not https",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTActionsAddress, Source: wardenclient.TokenSource{Kind: wardenclient.TokenActions}},
			summary: "The runner's token address can't be used",
			detail: "ACTIONS_ID_TOKEN_REQUEST_URL is not an https URL. The provider sends the job's request token over " +
				"https only.",
		},
		{
			name:    "the runner refused",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTActionsFailed, Source: actions, Status: 401, Attempts: 1},
			summary: "The runner gave no ID token",
			detail: "The token service at runner.example.com answered 401. Check that the job may request the token: " +
				"in GitHub Actions, permissions: id-token: write; in Forgejo Actions, enable-openid-connect: true.",
		},
		{
			name:    "the runner refused the audience",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTActionsFailed, Source: actions, Status: 400, Attempts: 1},
			summary: "The runner gave no ID token",
			detail: "The token service at runner.example.com answered 400. Check the value of " +
				"WARDEN_ACTIONS_ID_TOKEN_AUDIENCE, and that nothing in between, such as a proxy, answers for it.",
		},
		{
			name:    "the runner is failing",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTActionsFailed, Source: actions, Status: 503, Attempts: 3},
			summary: "The runner gave no ID token",
			detail: "The token service at runner.example.com answered 503, 3 times. Run the job again. If it lasts, check " +
				"that the runner can reach runner.example.com.",
		},
		{
			name: "the runner did not answer",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTActionsFailed, Source: actions, Attempts: 3,
				Err: errors.New("no answer in 5 seconds")},
			summary: "The runner gave no ID token",
			detail: "The request to the token service at runner.example.com failed, 3 times: no answer in 5 seconds. Run the " +
				"job again. If it lasts, check that the runner can reach runner.example.com.",
		},
		{
			name:    "the runner's answer holds no JWT",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTMalformed, Source: actions, Reason: "its answer has no value"},
			summary: "The runner gave no ID token",
			detail: "The token service at runner.example.com answered 200 with no JWT in it. Something in between, such as a " +
				"proxy, may have answered for it.",
		},
		{
			name:    "the runner's token has expired: this clock is ahead",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTExpired, Source: actions, ExpiresAt: jwtExp, Now: now},
			summary: "The JWT has expired",
			detail: "The token service at runner.example.com gave a JWT that expired at 10:42 (17m ago). A new token is valid " +
				"when it is given, so check this machine's clock: it reads 10:59.",
		},
		{
			name:    "token_env names an unset variable",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTVariableUnset, Source: tokenEnv},
			summary: "No JWT in TFC_WORKLOAD_IDENTITY_TOKEN",
			detail: "jwt.token_env names TFC_WORKLOAD_IDENTITY_TOKEN, and the variable is unset or empty. Check that " +
				"the pipeline sets it for the step that runs Terraform.",
		},
		{
			name: "a file that holds no JWT",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTMalformed, Source: tokenFile,
				Reason: "a JWT has 3 parts separated by dots, and this has 2"},
			summary: "Not a JWT",
			detail: "jwt.token_file: /run/ci/warden-token does not hold a JWT: a JWT has 3 parts separated by dots, and " +
				"this has 2. Look at what the pipeline wrote there: an error page or a whole JSON answer is a common cause.",
		},
		{
			name: "a Warden token in WARDEN_TOKEN",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTMalformed, Source: wardenToken,
				Reason: "a JWT has 3 parts separated by dots, and this has 1"},
			summary: "WARDEN_TOKEN is not a JWT",
			detail: "jwt = {} signs in with the JWT in WARDEN_TOKEN, and its value is not one: a JWT has 3 parts " +
				"separated by dots, and this has 1. A Warden token or a ticket can't sign Terraform in. Put the " +
				"pipeline's ID token in WARDEN_TOKEN, or name its file with jwt.token_file.",
		},
		{
			name:    "another variable that holds no JWT",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTMalformed, Source: tokenEnv, Reason: "its second part is not base64url"},
			summary: "TFC_WORKLOAD_IDENTITY_TOKEN is not a JWT",
			detail: "jwt.token_env names TFC_WORKLOAD_IDENTITY_TOKEN, and its value is not a JWT: its second part is not " +
				"base64url. Check what the pipeline puts in it.",
		},
		{
			name:    "expired",
			err:     &wardenclient.JWTError{Kind: wardenclient.JWTExpired, Source: tokenFile, ExpiresAt: jwtExp, Now: now},
			summary: "The JWT has expired",
			detail: "The JWT in /run/ci/warden-token expired at 10:42 (17m ago). The pipeline gets a new one before " +
				"Terraform runs. If the token is new, check this machine's clock: it reads 10:59.",
		},
		{
			name: "expired on another day",
			err: &wardenclient.JWTError{Kind: wardenclient.JWTExpired, Source: tokenFile,
				ExpiresAt: jwtExp.AddDate(0, 0, -2), Now: now},
			summary: "The JWT has expired",
			detail: "The JWT in /run/ci/warden-token expired at 2026-12-01 10:42 (48h17m ago). The pipeline gets a new " +
				"one before Terraform runs. If the token is new, check this machine's clock: it reads 10:59.",
		},
		{
			name:    "no role",
			err:     &wardenclient.NoRoleError{Method: "jwt", SignIn: jwtSignIn()},
			summary: "No Warden role",
			detail: "No role is set: not in the provider block, nor in WARDEN_ROLE. A JWT carries no role of its own. " +
				"Set the one a group grants this pipeline:\n\n    provider \"warden\" { role = \"infra-pipeline\" }",
		},
		{
			name:    "auth_namespace is a sibling",
			err:     &wardenclient.AuthNamespaceError{AuthNamespace: "team-b", From: "auth_namespace", Namespace: "team-a"},
			summary: "Invalid auth_namespace",
			detail: "auth_namespace \"team-b\" is neither the provider's namespace, team-a, nor one of its parents. " +
				"Warden checks a JWT in the namespace of the request or in one above it. Write \"/\" for the root.",
		},
		{
			name: "WARDEN_AUTH_NAMESPACE is not a namespace",
			err: &wardenclient.AuthNamespaceError{AuthNamespace: "team-a//x", From: "WARDEN_AUTH_NAMESPACE", Namespace: "team-a",
				Err: &wardenclient.NamespaceError{Namespace: "team-a//x", Reason: "it has an empty segment"}},
			summary: "Invalid WARDEN_AUTH_NAMESPACE",
			detail: "WARDEN_AUTH_NAMESPACE \"team-a//x\" can't be used: it has an empty segment. Write a path such as " +
				"team-a, or \"/\" for the root.",
		},

		// Configure: the server.
		{
			name:    "no auto_auth_path",
			err:     jwtConnectErr(wardenclient.ConnectNoAutoAuthPath, 400, `X-Warden-Auth-Namespace names namespace "team-a", which sets no auto_auth_path`),
			summary: "Namespace team-a admits no JWT",
			detail: "Namespace team-a sets no auto_auth_path, so no auth mount checks the JWT there. An operator sets it " +
				"to the pipeline's auth mount:\n\n    resource \"warden_identity_config\" \"this\" {\n      " +
				"auto_auth_path = warden_auth_jwt.github.mount_path\n    }\n\nIf a parent namespace admits the " +
				"pipeline, name it: auth_namespace = \"/\".",
		},
		{
			name: "no auto_auth_path in the root, which has no parent",
			err: edited(jwtConnectErr(wardenclient.ConnectNoAutoAuthPath, 400, "sets no auto_auth_path"),
				func(e *wardenclient.ConnectError) { e.SignIn.Credential.Namespace = "" }),
			summary: "Namespace root admits no JWT",
			detail: "Namespace root sets no auto_auth_path, so no auth mount checks the JWT there. An operator sets it " +
				"to the pipeline's auth mount:\n\n    resource \"warden_identity_config\" \"this\" {\n      " +
				"auto_auth_path = warden_auth_jwt.github.mount_path\n    }",
		},
		{
			name:    "the mount is gone",
			err:     jwtConnectErr(wardenclient.ConnectAuthMountGone, 401, "the namespace's auto_auth_path names no auth mount now"),
			summary: "Namespace team-a admits no JWT",
			detail: "The auth mount that team-a's auto_auth_path names is gone: it was disabled, or enabled again as a " +
				"new mount. An operator sets auto_auth_path again, with warden_identity_config.",
		},
		{
			name:    "the mount admits people",
			err:     jwtConnectErr(wardenclient.ConnectHumanMount, 401, "agent leg cannot admit through a human mount"),
			summary: "Namespace team-a admits no JWT",
			detail: "The auth mount that team-a's auto_auth_path names admits people (entity_kind = \"human\"). A " +
				"pipeline signs in through a mount that admits agents.",
		},
		{
			name:    "the mount takes certificates",
			err:     jwtConnectErr(wardenclient.ConnectOtherCredential, 401, `auth method "cert" at "auth/builders/" requires a TLS client certificate`),
			summary: "Namespace team-a's auth mount does not take a JWT",
			detail: "Warden says: auth method \"cert\" at \"auth/builders/\" requires a TLS client certificate. The mount " +
				"that team-a's auto_auth_path names takes no JWT. Name a namespace whose mount is a jwt, kubernetes or " +
				"spiffe mount with auth_namespace, or have an operator change auto_auth_path.",
		},
		{
			name: "no mount could decide",
			err: edited(jwtConnectErr(wardenclient.ConnectNoDecision, 0), func(e *wardenclient.ConnectError) {
				e.Err = respErr("GET", e.Step, 503, nil, `no auth mount could decide on the presented credential (mount "github/": not configured)`)
			}),
			summary: "No auth mount could check the JWT",
			detail: "https://warden.example.com answered sys/introspect/self with 503, and again when asked again: no " +
				"auth mount could decide on the presented credential (mount \"github/\": not configured). The mount is " +
				"not configured, or could not reach what verifies tokens: the issuer's keys, or a cluster's " +
				"TokenReview. Or the cluster refused the TokenReview call: the token that makes it must be valid for " +
				"the Kubernetes API, and its service account needs system:auth-delegator. Run again; if it lasts, an " +
				"operator checks the mount, and Warden's log, which has the cause.",
		},
		{
			name:    "the token was refused",
			err:     jwtConnectErr(wardenclient.ConnectNotAccepted, 401, "authentication failed"),
			summary: "Warden refused the JWT",
			detail: "https://warden.example.com did not admit the JWT in namespace team-a (authentication failed). " +
				"Warden does not say which check failed; its log does. The token says, unverified:\n\n" +
				"    iss  https://token.actions.githubusercontent.com\n    aud  warden\n    sub  " + pipeline + "\n" +
				"    iat  10:37, exp 10:42\n\nCompare them with the mount's bound_issuer, bound_audiences, " +
				"bound_subject, bound_claims and max_age, and check that the mount trusts the issuer's keys.",
		},
		{
			name: "a token with few claims was refused",
			err: edited(jwtConnectErr(wardenclient.ConnectNotAccepted, 401, "authentication failed"), func(e *wardenclient.ConnectError) {
				e.SignIn.Credential.Claims = wardenclient.Claims{Audience: []string{"a", "b"}, ExpiresAt: jwtExp.AddDate(1, 0, 0)}
			}),
			summary: "Warden refused the JWT",
			detail: "https://warden.example.com did not admit the JWT in namespace team-a (authentication failed). " +
				"Warden does not say which check failed; its log does. The token says, unverified:\n\n" +
				"    iss  (none)\n    aud  a, b\n    sub  (none)\n    iat  (none), exp 2027-12-03 10:42\n\nCompare them " +
				"with the mount's bound_issuer, bound_audiences, bound_subject, bound_claims and max_age, and check that " +
				"the mount trusts the issuer's keys.",
		},
		{
			name: "a proxy refused the request",
			err: edited(jwtConnectErr(wardenclient.ConnectNotAccepted, 0), func(e *wardenclient.ConnectError) {
				raw := respErr("GET", e.Step, 401, nil, "<html>Log in</html>")
				raw.RawError = true
				e.Err = raw
			}),
			summary: "The request was refused before Warden",
			detail: "GET sys/introspect/self was answered with 401 by something in front of Warden, such as a proxy: an " +
				"answer that is not Warden's: <html>Log in</html>.",
		},
		{
			name:    "role not granted, and why",
			err:     jwtConnectErr(wardenclient.ConnectRoleNotGranted, 403, notAssumable),
			summary: "Role not granted",
			detail: "Role \"infra-pipeline\" isn't granted to " + pipeline + " in namespace team-a.\n\nWarden says: " +
				notAssumable + "." + groupAdvice,
		},
		{
			name:    "role not granted, for a reason no group changes",
			err:     jwtConnectErr(wardenclient.ConnectRoleNotGranted, 403, `role "infra-pipeline" requires proof of key possession`),
			summary: "Role not granted",
			detail: "Role \"infra-pipeline\" isn't granted to " + pipeline + " in namespace team-a.\n\nWarden says: role " +
				"\"infra-pipeline\" requires proof of key possession.",
		},
		{
			name: "role not granted, no reason, nobody named",
			err: edited(jwtConnectErr(wardenclient.ConnectRoleNotGranted, 0),
				func(e *wardenclient.ConnectError) { e.Principal = "" }),
			summary: "Role not granted",
			detail:  "Role \"infra-pipeline\" isn't granted to this JWT in namespace team-a." + groupAdvice,
		},
		{
			name: "role not listed",
			err: edited(jwtConnectErr(wardenclient.ConnectRoleNotListed, 0),
				func(e *wardenclient.ConnectError) { e.Roles = []string{"auditor", "catalog-reader"} }),
			summary: "Role not granted",
			detail:  "Role \"infra-pipeline\" isn't granted to this JWT (it can use: auditor, catalog-reader).",
		},
		{
			name:    "role not listed, none is, and why",
			err:     jwtConnectErr(wardenclient.ConnectRoleNotListed, 403, notAssumable),
			summary: "Role not granted",
			detail: "Role \"infra-pipeline\" isn't granted to this JWT (no role is granted to it here).\n\nWarden says: " +
				notAssumable + ".",
		},
		{
			name:    "role undecided",
			err:     jwtConnectErr(wardenclient.ConnectRoleUndecided, 0),
			summary: "Warden could not decide on the role",
			detail: "Role \"infra-pipeline\" isn't granted to " + pipeline + " in namespace team-a, but an auth mount " +
				"could not decide on this JWT and may grant it. Try again; if it lasts, an operator checks that " +
				"namespace's auth mounts.",
		},

		// During the run.
		{
			name: "refused", c: jwtRuntime(), action: updating,
			err:     respErr("PUT", "sys/roles/deploy", 401, nil, "authentication failed"),
			summary: "Warden refused the JWT",
			detail: "Updating warden_role.deploy: Warden stopped admitting the JWT (authentication failed). The token may " +
				"have aged past the mount's max_age, this machine's clock and Warden's may differ, or the mount that " +
				"admits it changed, perhaps in this apply. What was written before is in the state.",
		},
		{
			name: "no auto_auth_path during the run", c: jwtRuntime(), action: updating,
			err:     respErr("PUT", "sys/roles/deploy", 400, nil, `X-Warden-Auth-Namespace names namespace "team-a", which sets no auto_auth_path`),
			summary: "Namespace team-a admits no JWT",
			detail: "Updating warden_role.deploy: namespace team-a sets no auto_auth_path, so no auth mount checks the " +
				"JWT. If this apply removed it, a person sets it again, from their own session.",
		},
		{
			name: "another 400", c: jwtRuntime(), action: updating,
			err:     respErr("PUT", "sys/roles/deploy", 400, nil, "unknown policy"),
			summary: "Updating warden_role.deploy failed",
			detail:  "unknown policy\n\nPUT sys/roles/deploy → 400",
		},
		{
			name: "the role is no longer granted", c: jwtRuntime(), action: updating,
			err:     respErr("PUT", "sys/roles/deploy", 403, nil, notAssumable),
			summary: "Role not granted",
			detail:  "Updating warden_role.deploy: role \"infra-pipeline\" may not PUT sys/roles/deploy.\n\n" + notAssumable,
		},
		{
			name: "expired, and the file holds no newer one", c: jwtRuntime(), action: updating,
			err: &api.ProofError{Err: &wardenclient.JWTError{Kind: wardenclient.JWTExpiredDuringRun, Source: tokenFile, ExpiresAt: jwtExp,
				Now: now, Err: &wardenclient.JWTError{Kind: wardenclient.JWTExpired, Source: tokenFile, ExpiresAt: jwtExp}}},
			summary: "The JWT expired during this run",
			detail: "Updating warden_role.deploy: the request was not sent. The JWT in /run/ci/warden-token expired at " +
				"10:42, and the file holds no newer one. What was written before is in the state: get a new token and " +
				"apply again. For a run that outlasts its token, keep the file fresh. " +
				"In GitHub or Forgejo Actions, the provider can request the tokens itself: write jwt = {} and set " +
				"WARDEN_ACTIONS_ID_TOKEN_AUDIENCE in the workflow, in place of the token.",
		},
		{
			name: "expired, and the file is empty now", c: jwtRuntime(), action: updating,
			err: &api.ProofError{Err: &wardenclient.JWTError{Kind: wardenclient.JWTExpiredDuringRun, Source: tokenFile, ExpiresAt: jwtExp,
				Now: now, Err: &wardenclient.JWTError{Kind: wardenclient.JWTFileEmpty, Source: tokenFile}}},
			summary: "The JWT expired during this run",
			detail: "Updating warden_role.deploy: the request was not sent. The JWT in /run/ci/warden-token expired at " +
				"10:42, and no newer one could be read: /run/ci/warden-token holds no JWT. What was written before is in " +
				"the state: get a new token and apply again. For a run that outlasts its token, keep the file fresh. " +
				"In GitHub or Forgejo Actions, the provider can request the tokens itself: write jwt = {} and set " +
				"WARDEN_ACTIONS_ID_TOKEN_AUDIENCE in the workflow, in place of the token.",
		},
		{
			name: "expired, from a variable", c: jwtRuntime(), action: updating,
			err: &api.ProofError{Err: &wardenclient.JWTError{Kind: wardenclient.JWTExpiredDuringRun, Source: wardenToken,
				ExpiresAt: jwtExp, Now: now}},
			summary: "The JWT expired during this run",
			detail: "Updating warden_role.deploy: the request was not sent. The JWT in WARDEN_TOKEN expired at 10:42, and " +
				"a token from the environment can't be replaced during a run. What was written before is in the state: " +
				"get a new token and apply again. Use a token that outlasts the run. " +
				"In GitHub or Forgejo Actions, the provider can request the tokens itself: write jwt = {} and set " +
				"WARDEN_ACTIONS_ID_TOKEN_AUDIENCE in the workflow, in place of the token.",
		},
		{
			name: "expired, and the runner gave no new one", c: jwtRuntime(), action: updating,
			err: &api.ProofError{Err: &wardenclient.JWTError{Kind: wardenclient.JWTExpiredDuringRun, Source: actions, ExpiresAt: jwtExp,
				Now: now, Err: &wardenclient.JWTError{Kind: wardenclient.JWTActionsFailed, Source: actions, Status: 503, Attempts: 3}}},
			summary: "The JWT expired during this run",
			detail: "Updating warden_role.deploy: the request was not sent. The job's ID token expired at 10:42, and no new " +
				"one was given: the token service at runner.example.com answered 503, 3 times. What was written before is " +
				"in the state: run the job again.",
		},
		{
			name: "a redirect", c: jwtRuntime(), action: updating,
			err: &api.RedirectError{HTTPMethod: "PUT", URL: "https://warden-2.example.com/v1/sys/roles/deploy",
				StatusCode: 307, Location: "https://warden-1.example.com:8400/v1/sys/roles/deploy"},
			summary: "Warden redirected the request",
			detail: "Updating warden_role.deploy: https://warden-2.example.com answered 307, pointing to " +
				"https://warden-1.example.com:8400. It is a standby that could not forward the request, or a proxy in " +
				"front of Warden. The provider never follows a redirect: it would carry the JWT to another address. Set " +
				"address to the active node, or to the load balancer in front of the cluster.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			summary, detail := describe(tt.c, tt.action, tt.err, now)
			if summary != tt.summary {
				t.Errorf("summary = %q, want %q", summary, tt.summary)
			}
			if detail != tt.detail {
				t.Errorf("detail:\n got: %s\nwant: %s", detail, tt.detail)
			}
			wantNoSignInCommand(t, summary+"\n"+detail)
		})
	}
}

// wantNoSignInCommand fails on a text that tells a pipeline to sign in.
func wantNoSignInCommand(t *testing.T, text string) {
	t.Helper()
	for _, s := range []string{"warden login", "warden role use", "this session", "the session", "your ticket", "Sign in"} {
		if strings.Contains(text, s) {
			t.Errorf("a jwt message says %q:\n%s", s, text)
		}
	}
}

// Every kind Configure can fail with under a JWT, and every answer during
// the run: one added later can't fall back to the session's text unseen.
func TestDescribeJWT_NeverASignInCommand(t *testing.T) {
	ticketOnly := map[wardenclient.ConnectErrorKind]bool{
		wardenclient.ConnectTicketRefused: true,
		wardenclient.ConnectClockSkew:     true,
		wardenclient.ConnectKeyRefused:    true,
		wardenclient.ConnectUnderFloor:    true,
	}
	for kind := wardenclient.ConnectUnreachable; kind <= wardenclient.ConnectNoDecision; kind++ {
		if ticketOnly[kind] {
			continue
		}
		t.Run(fmt.Sprintf("kind %d", kind), func(t *testing.T) {
			e := jwtConnectErr(kind, 0)
			e.Err = errors.New("boom")
			summary, detail := describe(nil, "Configuring the Warden provider", e, now)
			wantNoSignInCommand(t, summary+"\n"+detail)
		})
	}
	for _, status := range []int{400, 401, 403, 404, 409, 429, 500, 503} {
		for _, raw := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d, a proxy's: %t", status, raw), func(t *testing.T) {
				e := respErr("GET", "sys/roles/deploy", status, nil, "boom")
				e.RawError = raw
				summary, detail := describe(jwtRuntime(), "Reading warden_role.deploy", e, now)
				wantNoSignInCommand(t, summary+"\n"+detail)
			})
		}
	}
}

// A 403 is about the role's policies unless Warden refuses the role itself.
func TestRoleRefused(t *testing.T) {
	tests := []struct {
		msgs string
		want bool
	}{
		{`role "deployer" not found`, true},
		{`role "deployer" is not assumable: the caller's entity holds no static group granting it`, true},
		{`role "deployer" requires governed membership: only a static group listing a governed entity grants it`, true},
		{`role "deployer" requires proof of key possession: present a DPoP-bound ticket`, true},
		{"native identity (auth/ci/, repo:acme/infra) is unclaimed; unknown_aliases=deny", true},
		{"the credential presents no native identity through auth/ci/; unknown_aliases=deny", true},
		{"permission denied", false},
		{`role "another" not found`, false},
		{`role "deployer" is reserved`, false},
	}
	for _, tt := range tests {
		if got := roleRefused("deployer", tt.msgs); got != tt.want {
			t.Errorf("roleRefused(%q) = %t, want %t", tt.msgs, got, tt.want)
		}
	}
}
