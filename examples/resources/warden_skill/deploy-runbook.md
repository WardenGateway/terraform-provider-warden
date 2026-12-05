# Deploy runbook

Ship a release of a service through Warden, as the role `deployer`. You
never hold the pipeline's credentials: Warden adds them to each call.

1. Find the service and the version in the release ticket.
2. Ask the CI provider for the version's build. Stop if it failed.
3. Start the deployment through the CI provider, then follow it until it
   ends.
4. Report the outcome on the ticket, with the deployment's link.

When Warden refuses a call, read the `troubleshooting` skill before you
try again. Never send a refused call again as it was.
