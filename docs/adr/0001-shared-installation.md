# Share one installed server across local clients

Status: Accepted

## Context and constraints

A client with file access can edit a checkout. Users need to review updates before those edits
affect their next connection. Several clients may depend on the same local tools and tmux jobs.
The [design history](../design-decisions.md) records the original Mac Ops installation.

## Considered options

- Launch directly from the checkout. This makes development convenient but gives every edit immediate effect on reconnect.
- Install a copy for each client. This permits independent upgrades but creates several policy and version histories.
- Share one installed copy and manage the Desktop entry separately.

## Decision outcome

Use a shared, read-only copy of the server and policy. The installer stages and checks the candidate
before replacing the copy and updating the Desktop entry. The Python configuration helper stays
in the checkout. The installed server uses the system Python in isolated mode and needs no package build.

## Consequences

Changing the checkout leaves the installed files alone. The account owner can still replace those files.
Already running processes keep their loaded code and can launch helpers from the new copy.
Changes to helper arguments or saved job formats must account for mixed versions.

Use [detach](../runbook.md#update-remove-upgrade-from-mac-ops) to keep other clients working.
Full removal breaks their next connection. Keep a backup for [recovery](../runbook.md#recovery).
