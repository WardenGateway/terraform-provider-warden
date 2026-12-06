package diags

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/WardenGateway/terraform-provider-warden/internal/wardenclient"
	"github.com/stephnangue/warden/api"
)

// The messages of a JWT sign-in. A pipeline reads them, with nobody there to
// sign in: none names warden login or warden role use.

func isJWT(info wardenclient.SignInInfo) bool { return info.Method == "jwt" }

// describeJWT is a token the provider can't present: before any request in
// Configure, or an attempt that was not sent during the run.
func describeJWT(e *wardenclient.JWTError, action string, now time.Time) (string, string) {
	src := e.Source
	inFile := src.Kind == wardenclient.TokenFile

	switch e.Kind {
	case wardenclient.JWTFileUnreadable:
		return "The JWT can't be read", fmt.Sprintf("%s: %v. The pipeline writes its ID token there before Terraform "+
			"runs. To sign in with your own session instead, leave jwt unset, for example by making it null from a "+
			"variable.", src.Attr, e.Err)
	case wardenclient.JWTFileEmpty:
		return "The JWT file is empty", fmt.Sprintf("%s: %s holds no token. Check that the step that writes it ran, "+
			"and succeeded, before Terraform.", src.Attr, src)
	case wardenclient.JWTVariableUnset:
		if src.Attr == "" {
			return "No JWT in the environment", fmt.Sprintf("jwt = {} takes the JWT from the environment, and neither "+
				"variable is set: %s, which holds a token, or %s, which makes the provider request the job's ID token in "+
				"GitHub or Forgejo Actions. Set one in the step that runs Terraform, or name a file with jwt.token_file.",
				src, wardenclient.EnvActionsAudience)
		}
		return "No JWT in " + src.Name, fmt.Sprintf("%s names %s, and the variable is unset or empty. Check that the "+
			"pipeline sets it for the step that runs Terraform.", src.Attr, src)
	case wardenclient.JWTTwoSources:
		const summary = "Two sources for the JWT"
		if src.Attr == "" {
			return summary, fmt.Sprintf("jwt = {} takes the JWT from the environment, and two variables name one: %s "+
				"holds a token, and %s makes the provider request one from the Actions runner. The provider does not "+
				"choose between them. Unset one for the step that runs Terraform.", src, wardenclient.EnvActionsAudience)
		}
		return summary, fmt.Sprintf("%s names %s, and %s makes the provider request the JWT from the Actions runner. "+
			"The provider does not choose between them. Unset the variable for the step that runs Terraform, or write "+
			"jwt = {}.", src.Attr, src, wardenclient.EnvActionsAudience)
	case wardenclient.JWTActionsUnset:
		return "This job can't request an ID token", fmt.Sprintf("%s is set, and %s is unset. The runner sets it only in "+
			"a job that may request the token. In GitHub Actions, the job needs:\n\n"+
			"    permissions:\n"+
			"      id-token: write\n\n"+
			"In Forgejo Actions:\n\n"+
			"    enable-openid-connect: true\n\n"+
			"Outside such a job, unset %[1]s.", wardenclient.EnvActionsAudience, e.Variable)
	case wardenclient.JWTActionsAddress:
		return "The runner's token address can't be used", wardenclient.EnvActionsRequestURL + " is not an https URL. " +
			"The provider sends the job's request token over https only."
	case wardenclient.JWTActionsFailed:
		return noIDToken, sentence(tokenServiceFailed(e)) + " " + tokenServiceAdvice(e)
	case wardenclient.JWTMalformed:
		switch {
		case src.Kind == wardenclient.TokenActions:
			return noIDToken, sentence(tokenServiceFailed(e)) + " " + tokenServiceAdvice(e)
		case inFile:
			return "Not a JWT", fmt.Sprintf("%s: %s does not hold a JWT: %s. Look at what the pipeline wrote there: an "+
				"error page or a whole JSON answer is a common cause.", src.Attr, src, e.Reason)
		case src.Name == api.EnvWardenToken:
			attr := src.Attr
			if attr == "" {
				attr = "jwt = {}"
			}
			return src.Name + " is not a JWT", fmt.Sprintf("%s signs in with the JWT in %s, and its value is not one: "+
				"%s. A Warden token or a ticket can't sign Terraform in. Put the pipeline's ID token in %s, or name its "+
				"file with jwt.token_file.", attr, src, e.Reason, src)
		}
		return src.Name + " is not a JWT", fmt.Sprintf("%s names %s, and its value is not a JWT: %s. Check what the "+
			"pipeline puts in it.", src.Attr, src, e.Reason)
	case wardenclient.JWTExpired:
		if src.Kind == wardenclient.TokenActions {
			return "The JWT has expired", fmt.Sprintf("%s gave a JWT that expired at %s (%s ago). A new token is valid "+
				"when it is given, so check this machine's clock: it reads %s.", capitalize(src.String()),
				moment(e.ExpiresAt, now), humanDuration(e.Now.Sub(e.ExpiresAt)), clock(e.Now, now))
		}
		return "The JWT has expired", fmt.Sprintf("The JWT in %s expired at %s (%s ago). The pipeline gets a new one "+
			"before Terraform runs. If the token is new, check this machine's clock: it reads %s.",
			src, moment(e.ExpiresAt, now), humanDuration(e.Now.Sub(e.ExpiresAt)), clock(e.Now, now))
	case wardenclient.JWTExpiredDuringRun:
		var last *wardenclient.JWTError
		hasLast := errors.As(e.Err, &last)
		if src.Kind == wardenclient.TokenActions {
			detail := fmt.Sprintf("%sthe request was not sent. The job's ID token expired at %s", lead(action),
				moment(e.ExpiresAt, now))
			if hasLast {
				detail += ", and no new one was given: " + tokenServiceFailed(last)
			}
			return "The JWT expired during this run", detail + ". What was written before is in the state: run the job again."
		}
		why, advice := "a token from the environment can't be replaced during a run", "Use a token that outlasts the run."
		if inFile {
			why, advice = "the file holds no newer one", "For a run that outlasts its token, keep the file fresh."
			if hasLast && last.Kind != wardenclient.JWTExpired {
				why = "no newer one could be read: " + last.Error()
			}
		}
		advice += " " + wardenclient.AdviceActions
		return "The JWT expired during this run", fmt.Sprintf("%sthe request was not sent. The JWT in %s expired at %s, "+
			"and %s. What was written before is in the state: get a new token and apply again. %s",
			lead(action), src, moment(e.ExpiresAt, now), why, advice)
	}
	return "The JWT can't be used", sentence(e.Error())
}

const noIDToken = "The runner gave no ID token"

// tokenServiceFailed says what the Actions runner's token service did
// instead of giving a token. Its answer's body is never in e.
func tokenServiceFailed(e *wardenclient.JWTError) string {
	switch e.Kind {
	case wardenclient.JWTMalformed:
		return e.Source.String() + " answered 200 with no JWT in it"
	case wardenclient.JWTActionsFailed:
	default:
		return e.Error()
	}
	what := fmt.Sprintf("%s answered %d", e.Source, e.Status)
	if e.Status == 0 {
		what = "the request to " + e.Source.String() + " failed"
	}
	if e.Attempts > 1 {
		what += fmt.Sprintf(", %d times", e.Attempts)
	}
	if e.Err != nil {
		what += ": " + e.Err.Error()
	}
	return what
}

func tokenServiceAdvice(e *wardenclient.JWTError) string {
	const between = "such as a proxy"
	switch {
	case e.Kind == wardenclient.JWTMalformed:
		return "Something in between, " + between + ", may have answered for it."
	case e.Status == 401 || e.Status == 403:
		return "Check that the job may request the token: in GitHub Actions, permissions: id-token: write; in Forgejo " +
			"Actions, enable-openid-connect: true."
	case e.Status >= 300 && e.Status < 500 && e.Status != 429:
		return "Check the value of " + wardenclient.EnvActionsAudience + ", and that nothing in between, " + between +
			", answers for it."
	}
	return "Run the job again. If it lasts, check that the runner can reach " + e.Source.Name + "."
}

func describeAuthNamespace(e *wardenclient.AuthNamespaceError) (string, string) {
	summary := "Invalid " + e.From
	var nsErr *wardenclient.NamespaceError
	if errors.As(e.Err, &nsErr) {
		return summary, fmt.Sprintf("%s %q can't be used: %s. Write a path such as team-a, or \"/\" for the root.",
			e.From, e.AuthNamespace, nsErr.Reason)
	}
	return summary, fmt.Sprintf("%s %q is neither the provider's namespace, %s, nor one of its parents. Warden checks a "+
		"JWT in the namespace of the request or in one above it. Write \"/\" for the root.",
		e.From, e.AuthNamespace, displayNamespace(e.Namespace))
}

// describeConnectJWT is what stopped Configure after a JWT was attached. ok
// is false for a kind that reads the same whatever the sign-in.
func describeConnectJWT(e *wardenclient.ConnectError, now time.Time) (summary, detail string, ok bool) {
	addr := e.SignIn.Address
	// The namespace that checks the JWT, and grants its roles.
	ns := displayNamespace(e.SignIn.Credential.Namespace)
	noJWT := "Namespace " + ns + " admits no JWT"

	// Warden's reason, when a management path gave one.
	reason, says := "", ""
	if e.Step == wardenclient.StepIdentityConfig {
		reason = serverMessagesOf(e.Err)
		says = "\n\nWarden says: " + reason + "."
	}

	switch e.Kind {
	case wardenclient.ConnectNoAutoAuthPath:
		detail = fmt.Sprintf("Namespace %s sets no auto_auth_path, so no auth mount checks the JWT there. An operator "+
			"sets it to the pipeline's auth mount:\n\n"+
			"    resource \"warden_identity_config\" \"this\" {\n"+
			"      auto_auth_path = warden_auth_jwt.github.mount_path\n"+
			"    }", ns)
		if e.SignIn.Credential.Namespace != "" {
			detail += "\n\nIf a parent namespace admits the pipeline, name it: auth_namespace = \"/\"."
		}
		return noJWT, detail, true
	case wardenclient.ConnectAuthMountGone:
		return noJWT, fmt.Sprintf("The auth mount that %s's auto_auth_path names is gone: it was disabled, or enabled "+
			"again as a new mount. An operator sets auto_auth_path again, with warden_identity_config.", ns), true
	case wardenclient.ConnectHumanMount:
		return noJWT, fmt.Sprintf("The auth mount that %s's auto_auth_path names admits people (entity_kind = "+
			"\"human\"). A pipeline signs in through a mount that admits agents.", ns), true
	case wardenclient.ConnectOtherCredential:
		return "Namespace " + ns + "'s auth mount does not take a JWT", fmt.Sprintf("Warden says: %s. The mount that "+
			"%s's auto_auth_path names takes no JWT. Name a namespace whose mount is a jwt, kubernetes or spiffe mount "+
			"with auth_namespace, or have an operator change auto_auth_path.", reason, ns), true
	case wardenclient.ConnectNoDecision:
		return "No auth mount could check the JWT", fmt.Sprintf("%s answered %s with 503, and again when asked again: "+
			"%s. The mount is not configured, or could not reach what verifies tokens: the issuer's keys, or a "+
			"cluster's TokenReview. Or the cluster refused the TokenReview call: the token that makes it must be "+
			"valid for the Kubernetes API, and its service account needs system:auth-delegator. Run again; if it "+
			"lasts, an operator checks the mount, and Warden's log, which has the cause.",
			addr, e.Step, serverMessagesOf(e.Err)), true
	case wardenclient.ConnectNotAccepted:
		var respErr *api.ResponseError
		if errors.As(e.Err, &respErr) && respErr.RawError {
			summary, detail = proxyRefused("", respErr)
			return summary, detail, true
		}
		return "Warden refused the JWT", fmt.Sprintf("%s did not admit the JWT in namespace %s (%s). Warden does not "+
			"say which check failed; its log does. The token says, unverified:\n\n%s\n\nCompare them with the mount's "+
			"bound_issuer, bound_audiences, bound_subject, bound_claims and max_age, and check that the mount trusts "+
			"the issuer's keys.", addr, ns, serverMessagesOf(e.Err), claimLines(e.SignIn.Credential.Claims, now)), true
	case wardenclient.ConnectRoleNotGranted:
		detail = fmt.Sprintf("Role %q isn't granted to %s in namespace %s.%s",
			e.Role, principal(e.SignIn, e.Principal), displayNamespace(e.CredentialNamespace), says)
		// Any other reason is not about groups, and says enough.
		if reason == "" || strings.Contains(reason, "is not assumable") {
			detail += fmt.Sprintf("\n\nA group of namespace %s grants a pipeline its role: a static group that lists "+
				"its entity, or a virtual group whose rule matches what the mount verified.",
				displayNamespace(e.CredentialNamespace))
		}
		return "Role not granted", detail, true
	case wardenclient.ConnectRoleNotListed:
		can := "no role is granted to it here"
		if len(e.Roles) > 0 {
			can = "it can use: " + strings.Join(e.Roles, ", ")
		}
		return "Role not granted", fmt.Sprintf("Role %q isn't granted to this JWT (%s).%s", e.Role, can, says), true
	}
	return "", "", false
}

// describeResponseJWT is a refusal of the JWT itself during the run. ok is
// false for an answer about anything else.
func describeResponseJWT(c *call, action string, e *api.ResponseError) (summary, detail string, ok bool) {
	if e.RawError {
		if e.StatusCode != 401 {
			return "", "", false
		}
		summary, detail = proxyRefused(action, e)
		return summary, detail, true
	}
	msgs := serverMessages(e)
	switch {
	case e.StatusCode == 401:
		return "Warden refused the JWT", fmt.Sprintf("%sWarden stopped admitting the JWT (%s). The token may have aged "+
			"past the mount's max_age, this machine's clock and Warden's may differ, or the mount that admits it "+
			"changed, perhaps in this apply. What was written before is in the state.", lead(action), msgs), true
	case e.StatusCode == 400 && strings.Contains(msgs, "sets no auto_auth_path"):
		ns := displayNamespace(c.signIn.Credential.Namespace)
		return "Namespace " + ns + " admits no JWT", fmt.Sprintf("%snamespace %s sets no auto_auth_path, so no auth "+
			"mount checks the JWT. If this apply removed it, a person sets it again, from their own session.",
			lead(action), ns), true
	}
	return "", "", false
}

// proxyRefused is a 401 that is not Warden's: the token did not reach it.
func proxyRefused(action string, e *api.ResponseError) (string, string) {
	return "The request was refused before Warden", withLead(action, fmt.Sprintf("%s %s was answered with 401 by "+
		"something in front of Warden, such as a proxy: %s.", e.HTTPMethod, requestPath(e.URL), serverMessages(e)))
}

// claimLines lists what a token says of itself. The claims are cleaned where
// they are read.
func claimLines(c wardenclient.Claims, now time.Time) string {
	or := func(s string) string {
		if s == "" {
			return "(none)"
		}
		return s
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "(none)"
		}
		return moment(t, now)
	}
	return fmt.Sprintf("    iss  %s\n    aud  %s\n    sub  %s\n    iat  %s, exp %s",
		or(c.Issuer), or(strings.Join(c.Audience, ", ")), or(c.Subject), at(c.IssuedAt), at(c.ExpiresAt))
}

// moment is t's time of day where now is, with its date when that is another
// day: 10:42, or 2026-12-02 10:42.
func moment(t, now time.Time) string {
	t = t.In(now.Location())
	if t.Format(time.DateOnly) == now.Format(time.DateOnly) {
		return clock(t, now)
	}
	return t.Format("2006-01-02 15:04")
}

// roleRefused reports whether a 403's messages refuse the role itself, or
// the identity that asks for it, rather than what its policies allow: Warden
// then names the role that was sent, or the native identity.
func roleRefused(role, msgs string) bool {
	if rest, ok := strings.CutPrefix(msgs, fmt.Sprintf("role %q ", role)); ok && role != "" {
		for _, why := range []string{"not found", "is not assumable", "requires governed membership", "requires proof of key possession"} {
			if strings.HasPrefix(rest, why) {
				return true
			}
		}
	}
	return strings.HasPrefix(msgs, "native identity (") || strings.HasPrefix(msgs, "the credential presents no native identity")
}
