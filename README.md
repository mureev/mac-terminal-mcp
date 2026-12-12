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

Commands run in a macOS sandbox by default. Mac Terminal adds no approval dialogs.<br>
To install it, give your agent this link:

```
https://github.com/mureev/mac-terminal-mcp
```

</div>

---

## What it is

Mac Terminal connects Claude Desktop to a shell on your Mac. Ask Claude in Chat or Cowork to run your project's
tests, edit a file, or start a build in tmux and check on it later. Commands use the tools installed on your Mac.

One Python file, standard library only. No npm, no telemetry, no self-update.

- **No approval dialogs.** By default, shell commands run inside one macOS sandbox profile (Seatbelt, the mechanism behind Claude
  Code's own sandbox).
- **What the sandbox stops:** reading `~/.ssh`, `~/.aws` and the Keychain; writing outside your home folder; changing
  files that run later (shell startup files, LaunchAgents, git hooks, Claude's config).
- **What it doesn't stop:** inside your home folder Claude can change or delete files, and the network is on.
- **When it blocks something you asked for** (a `git push`, a `brew install`), Claude reruns it outside the sandbox with
  a one-line reason, and that is logged.

## Is it for you?

Use it if you want **Chat or Cowork in Claude Desktop** to work directly with local files and command-line tools.
If you already use Claude Code or Codex with a local shell, you can skip this installation.

The installer configures Claude Desktop only. [Manual setup for other MCP clients](AGENTS.md#other-mcp-clients)
is optional.

## For agents

Everything an agent needs, to install it and then to use it, is in **[AGENTS.md](AGENTS.md)**. Read it before installing.

## License

[MIT](LICENSE).
