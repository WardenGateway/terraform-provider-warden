# GitHub issue triage

Triage the new issues of Acme's api and web repositories for the employee
you act for, through Warden, as the role `triage`. Warden adds the GitHub
token to each call; you never hold it.

1. List the issues opened since your last run that have no label.
2. For each one, read it and search for an open issue it repeats.
3. Comment on it: a one-line summary, the duplicate if you found one, and
   the team it belongs to.
4. Never close, merge or push: those tools are refused.

Each call needs the employee's token. When Warden answers 401, your client
signs the employee in, then calls again. When Warden refuses a call for
another reason, read the `troubleshooting` skill before you try again.
