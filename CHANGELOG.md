## 0.1.0 (Unreleased)

FEATURES:

* provider: sign in with a JWT (`jwt`), from a file or an environment variable, through Warden's jwt, kubernetes and spiffe auth methods. A `jwt` that fails is an error: the provider never uses a `warden login` session in its place.
* provider: in GitHub and Forgejo Actions, `jwt = {}` with `WARDEN_ACTIONS_ID_TOKEN_AUDIENCE` set in the workflow makes the provider request the job's ID token and renew it during the run.
* provider: `auth_namespace` names the parent namespace that checks the JWT.
