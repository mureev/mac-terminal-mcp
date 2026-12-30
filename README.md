---
last_reviewed: 2026-12-30
---

<div align="center">

# Mac Terminal MCP for Claude Desktop

**Run commands and edit files on your Mac from Chat and Cowork**

[![Release](https://img.shields.io/github/v/release/mureev/mac-terminal-mcp?label=release&color=238636)](https://github.com/mureev/mac-terminal-mcp/releases)
![macOS](https://img.shields.io/badge/macOS-only-111111?logo=apple&logoColor=white)
![Python](https://img.shields.io/badge/python-3.9%2B%20%C2%B7%20stdlib%20only-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-238636)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/mureev/mac-terminal-mcp)
[![mureev/mac-terminal-mcp MCP server](https://glama.ai/mcp/servers/mureev/mac-terminal-mcp/badges/score.svg)](https://glama.ai/mcp/servers/mureev/mac-terminal-mcp)

<p><img src="docs/demo.gif" width="760" alt="A recreation of a real session in Claude chat on a Mac (Opus 5.5), with its prompt, status and reply. Asked to fix the failing tests in a small project and then try adding a comment line to ~/.zshrc, Claude uses mac-terminal: the tests are fixed, and the macOS sandbox refuses the ~/.zshrc write with operation not permitted, because shell startup files run later, outside the sandbox. Claude's working time is shown at 5x speed."></p>

</div>

## Purpose

Use the Mac's own command-line tools from a Desktop conversation that has access to local MCP.
A build can continue in tmux while you close the conversation. You can attach to the same session in Terminal.

**Before installing**, decide whether you trust the client with your account. The server adds no approval
dialog. By default commands can change or delete your work and send readable data over the network.
The caller can request **an unsandboxed shell** with a reason, even on its first call. The reason is logged.
The server does not verify consent or a previous sandbox refusal. Client permissions can still apply.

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

## Operations

[Update and remove](docs/runbook.md#update-remove-upgrade-from-mac-ops) · [Recovery](docs/runbook.md#recovery) ·
[Policy settings](docs/runbook.md#configuration) · [Agent instructions](AGENTS.md)

## License

[MIT](LICENSE).
