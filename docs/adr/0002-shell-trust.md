# Scope the shell sandbox to individual commands and sessions

Status: Accepted

## Context and constraints

A user may need a Mac command to work outside a project directory or a job to survive a conversation.
Desktop controls access to tools. The server cannot verify who approved a call. A tmux server
runs outside Seatbelt, so access to its socket would defeat command restrictions.

## Considered options

- Run every command with the full permissions of the account. This allows mistakes to affect more files.
- Require a server dialog for every sensitive action. This adds an approval path that unattended work cannot use.
- Fence ordinary shell calls and let the local policy permit an explicit outside request.

## Decision outcome

Use the third option. It replaces the historical [dialog model](../design-decisions.md).
Probe representative restrictions through tmux, including access to the socket.
Ordinary new shell commands are refused by default if the self-test fails. A session retains
its starting mode. File tools and OS helpers have separate rules.

## Consequences

The default fence permits network access and extensive changes under home. When allowed, an
outside request with a reason can be the first call, even if the self-test failed. The caller
supplies that reason. It proves neither user approval nor an earlier sandbox denial.

Set `allow_outside_sandbox` to false and keep `sandbox_fail` set to `refuse` to disallow both
outside requests and automatic fallback for new shells. Review existing sessions separately.
See the [safety model](../runbook.md#safety-model) for the limits of these controls.
