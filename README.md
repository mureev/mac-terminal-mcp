<!-- last_reviewed: 2026-12-30 -->

# Mac Terminal MCP

Run Mac commands from Claude Desktop via local MCP. Start a build in chat and reconnect in Terminal with tmux.
[Agent instructions](AGENTS.md) · [Safety model](docs/runbook.md#safety-model)

![A paper ribbon connects a chat bubble to a terminal on a Mac](docs/chat-to-terminal.jpg)

## Try it without installing the server

On macOS with Python 3.9+ and tmux, [download the source](https://github.com/mureev/mac-terminal-mcp/archive/refs/heads/main.zip),
unzip it and open the project folder in Terminal. Review the code before running it.

```sh
/usr/bin/python3 -B \
  -m unittest discover \
  -s tests \
  -k F1_desktop_demo -v
```

Look for **Ran 1 test** and **OK** with no skips. `OK (skipped=1)` means the check did not run.
The test checks for `Darwin` and a refused `.envrc` write in a temporary directory.
It does not test Claude Desktop or reconnecting to a running job.

**Before connecting Claude**, decide whether you trust the client with your account.
The server adds no approval dialog. By default commands can change or delete your work and send
readable data over the network. The caller can request **an unsandboxed shell** with a reason,
even on its first call. The reason is logged. The server does not verify consent or a previous
sandbox refusal. Client permissions can still apply.

## Purpose

Use your Mac’s command-line tools from a Desktop conversation. To check a long job after closing
the chat, run `tmux -L mac-terminal ls` in Terminal and [attach by session name](docs/runbook.md#using-it)
with the default socket. Check that you see the same job.

### What the test checks

Here is what the server returned over MCP in a temporary home on macOS. Paths and timing are shortened.

```text
run          $ /usr/bin/uname -s
             exit 0 · fenced: macOS sandbox
             Darwin

write_file   refused: $DEMO/.envrc is protected …
             (policy protected_writes)
```

### Does your client need this?

- **Desktop Chat** — check for `mac-terminal` in a new conversation after restarting.
  Ask for `status`, then ask Mac Terminal to run `/usr/bin/uname -s`.
- **Cowork** — check again in a separate task. If you only need files in a connected folder,
  try [Cowork's built-in tools](https://support.claude.com/en/articles/10065433-install-claude-desktop) first.
  A workspace shell can report Linux. Check the tool used and the result independently.
- **Already using [Claude Code](https://code.claude.com/docs/en/sandboxing)?** Its local shell and
  domain controls may cover the whole task. [Desktop Commander](https://github.com/wonderwhy-er/DesktopCommanderMCP)
  also offers processes and file search. Choose Mac Terminal for a single Python server, attachable tmux
  jobs and a per-command sandbox choice. For process-wide restrictions and network filtering, consider
  [Sandbox Runtime](https://github.com/anthropics/sandbox-runtime).

The demonstration tests stdio only. Neither Desktop mode is verified by that run. Availability depends
on client version, permissions and [connector type](https://support.claude.com/en/articles/11725091-when-to-use-desktop-and-web-connectors).
A plugin referencing a local MCP server and a manually registered Desktop server have different setup paths.

## Consumers & Dependencies

The installer registers a local stdio server with Claude Desktop on macOS. You need command line tools
with `/usr/bin/python3` 3.9+, git and tmux. The server uses the Python standard library. No telemetry or
self-update. [Other clients](docs/runbook.md#other-mcp-clients) share the installed files if configured manually.

## Run locally

Read the [guide](docs/runbook.md#before-installing) first. From Terminal in a reviewed checkout, use
`bash install.sh --check` for preflight, then `bash install.sh` after consent. The installer can quit Claude.
Restart Desktop and ask for `mac-terminal` → `status` in a new conversation. Check the version and fence result.
See [development and tests](AGENTS.md#development) for running without installation.

## Main flows

| Journey | Request and observable result |
|---|---|
| F1 | A user asks Claude to [run a command](docs/runbook.md#using-it) and gets output, exit status or refusal. |
| F2 | A user asks to [read or edit](docs/runbook.md#all-tools) a file. Exact edits apply once, ambiguous matches leave it unchanged unless replacing all. |
| F3 | A user starts a [long job](docs/runbook.md#using-it) and reconnects to see output and the exit marker. |
| F4 | An owner [installs or removes](docs/runbook.md#install) the copy and checks the Desktop registration. |
| F5 | A user [opens an item, posts a notification or keeps the Mac awake](docs/runbook.md#all-tools) through macOS. |

## Architecture

Desktop launches the [installed Python server](mac_terminal_mcp.py) and exchanges JSON-RPC over stdio.
The server advertises tool schemas via `tools/list`. It loads [policy](policy.json) at startup and records
local calls. A failed initial audit write stops the tool. A missing completion record leaves the result unknown.

| Path | Boundary and failure |
|---|---|
| F1, F3 | tmux runs commands under Seatbelt by default. Writes target home and temp with listed exceptions. A failed self-test blocks ordinary new shells by default. Explicit outside requests are independent. Sessions keep their original mode. |
| F2 | Python checks paths separately. Some file operations use tmux for macOS privacy permissions. Protected writes are refused. |
| F4 | The installer owns the installed copy and Desktop entry. The clone is separate. Restart clients after changes. |
| F5 | OS helpers operate outside the shell sandbox. App permissions and user settings can prevent the requested effect. |

See the [safety model](docs/runbook.md#safety-model) for exact limits, including optional Keychain guards.
File rules and command text checks cannot prevent all remote access or protect every secret.

The design records explain [why clients share an installation](docs/adr/0001-shared-installation.md)
and [which calls use the shell sandbox](docs/adr/0002-shell-trust.md).

## Operations

[Update and remove](docs/runbook.md#update-remove-upgrade-from-mac-ops) · [Recovery](docs/runbook.md#recovery) ·
[Policy settings](docs/runbook.md#configuration) · [Agent instructions](AGENTS.md)

## License

[![Release](https://img.shields.io/github/v/release/mureev/mac-terminal-mcp?label=release&color=238636)](https://github.com/mureev/mac-terminal-mcp/releases)
![macOS](https://img.shields.io/badge/macOS-only-111111?logo=apple&logoColor=white)
![Python](https://img.shields.io/badge/python-3.9%2B%20%C2%B7%20stdlib%20only-3776AB?logo=python&logoColor=white)

[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/mureev/mac-terminal-mcp)
[![mureev/mac-terminal-mcp MCP server](https://glama.ai/mcp/servers/mureev/mac-terminal-mcp/badges/score.svg)](https://glama.ai/mcp/servers/mureev/mac-terminal-mcp)

[MIT](LICENSE).
