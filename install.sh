#!/bin/bash
# Installs Mac Terminal MCP ("mac-terminal") in the Claude desktop app: a sandboxed terminal for Claude on this Mac.
# The default sandbox restricts selected paths and programs. Network access is on. The caller can request
# unsandboxed execution with a reason. The server adds no approval prompt. Upgrading from Mac Ops
# (0.6 and before, "mac-ops"): the install replaces its entry and installed copy
# and leaves its state folder (the old audit log) where it is.
#
#   bash install.sh                install, or update to what this folder holds now (review `git diff` first)
#   bash install.sh --check        change nothing: installed copy vs this folder, the Claude entry, tmux, the audit
#                                  log, keep_awake, the sessions, and any old Mac Ops install
#   bash install.sh --remove       remove the mac-terminal entry and its installed copy (keeps its state folder)
#                                  Other clients will lose this server on restart. To keep the copy, use:
#   bash install.sh --remove --keep-copy   remove only the Claude entry and keep the shared copy
#   bash install.sh --skip-tests   install without running the tests first
#
# Why a copy. This folder is writable by every Claude session connected to it. If Claude desktop ran the server from
# here, any session could change what the next call runs. So this script copies mac_terminal_mcp.py and policy.json
# to ~/.config/claude-mcp/mac-terminal/ (read-only files), and Claude desktop runs that copy with the system Python
# (/usr/bin/python3 -I -B). Updating = review the diff, commit, run this script again. No package manager is involved:
# the server is one file of Python's standard library, so nothing changes under you between updates.
#
# What it does, in order:
#   1. Checks /usr/bin/python3 (3.9 or newer), tmux (brew install tmux) and policy.json.
#   2. Runs the tests (tmux sessions on a test socket, temporary folders and scratch probes).
#   3. Quits Claude while its config is edited, so the app can't write an older copy back. Reopens it at the end.
#   4. Stages the read-only copy (policy.json gets tmux's full path), checks it answers the MCP handshake, and
#      runs the sandbox self-test (if it fails, ordinary new shell requests are refused, or run unsandboxed if the policy's
#      sandbox_fail says so; text file tools keep working).
#   5. Backs up claude_desktop_config.json to ~/.config/claude-mcp/backups/, then publishes the copy and adds or replaces ONLY the
#      mac-terminal entry (and removes an old mac-ops one). Every other entry is kept; the result is parsed back
#      before it replaces the file.
#   6. Removes an old Mac Ops copy at ~/.config/claude-mcp/mac-ops/ (that folder only).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
NAME="mac-terminal"; TITLE="Mac Terminal MCP"; SERVER_PY="mac_terminal_mcp.py"; ENV_PREFIX="MAC_TERMINAL"
OLD_NAME="mac-ops"; OLD_TITLE="Mac Ops"; OLD_SOCKET="claude"     # 0.6 and before
DEST="${MCP_DEST:-$HOME/.config/claude-mcp}"
INST="$DEST/$NAME"
OLD_INST="$DEST/$OLD_NAME"
OLD_STATE="$HOME/.local/state/$OLD_NAME"
CFG="${CLAUDE_CONFIG:-$HOME/Library/Application Support/Claude/claude_desktop_config.json}"
PY=/usr/bin/python3

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '\n\033[31mSTOPPED: %s\033[0m\n' "$*" >&2; exit 1; }

MODE=install; TESTS=1; KEEP_COPY=0
for a in "$@"; do
  case "$a" in
    --check|--remove)
      [ "$MODE" = install ] || die "Choose either --check or --remove, once."
      MODE="${a#--}" ;;
    --keep-copy) KEEP_COPY=1 ;;
    --skip-tests) TESTS=0 ;;
    -h|--help) sed -n '2,/^#   bash install.sh --skip-tests/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "Unknown argument '$a'. See --help for usage." ;;
  esac
done
if [ "$KEEP_COPY" = 1 ] && [ "$MODE" != remove ]; then die "--keep-copy requires --remove."; fi
if [ "$TESTS" = 0 ] && [ "$MODE" != install ]; then die "--skip-tests is for installation only."; fi
# A change goes live only when a person installs it: not from a command this server runs (it sets MAC_TERMINAL=1;
# Mac Ops set MAC_OPS=1). A speed bump like the deny lists (outside_sandbox is a shell as you), and it says so.
if { [ -n "${MAC_TERMINAL:-}" ] || [ -n "${MAC_OPS:-}" ]; } && [ "$MODE" != check ]; then
  die "install.sh runs from your own Terminal, not through $TITLE or $OLD_TITLE. --check is fine from anywhere."
fi

[ -x "$PY" ] || die "No $PY. Install the Xcode command line tools (xcode-select --install)."
"$PY" -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
  || die "$PY is older than 3.9. Update the Xcode command line tools (xcode-select --install)."
TMUX_BIN="$(command -v tmux || true)"
for c in /opt/homebrew/bin/tmux /usr/local/bin/tmux; do [ -z "$TMUX_BIN" ] && [ -x "$c" ] && TMUX_BIN="$c"; done
# A policy.local.json next to policy.json (git-ignored) is installed instead of it: this Mac's own folders and paths.
POLICY_SRC="$HERE/policy.json"; [ -f "$HERE/policy.local.json" ] && POLICY_SRC="$HERE/policy.local.json"
pol() {  # pol KEY DEFAULT: a value of the policy being installed (lists joined with ", ")
  "$PY" -I -c 'import json,os,sys; v=json.load(open(sys.argv[1])).get(sys.argv[2], sys.argv[3]); print(", ".join(os.path.expanduser(x) for x in v) if isinstance(v, list) else os.path.expanduser(v))' "$POLICY_SRC" "$1" "$2"
}
PROTECTED="$(pol protected_folders "")"; PROTECTED="${PROTECTED:-none}"
STATE="$(pol state_dir "~/.local/state/$NAME")"
SOCKET="$(pol tmux_socket "$NAME")"

STAGE=""; BK=""; REOPEN=0
finish() {
  if [ -n "$STAGE" ]; then rm -rf "$STAGE"; fi
  if [ "${REOPEN:-0}" = 1 ]; then open -a Claude >/dev/null 2>&1 && printf "  Claude reopened\n"; fi
}
trap finish EXIT
claude_running() { [ -z "${SKIP_APP_CONTROL:-}" ] && pgrep -u "$EUID" -x Claude >/dev/null 2>&1; }
quit_claude() {
  claude_running || return 0
  say "Claude is open. It has to be closed while its config is edited."
  [ -t 0 ] || die "Claude is open and there's no terminal to ask in. Quit Claude (Cmd+Q) and run this again from Terminal."
  read -r -p "  Quit Claude now? It reopens at the end. [Y/n] " a
  [[ "$a" =~ ^[Nn]$ ]] && die "Quit Claude (Cmd+Q) and run this again."
  osascript -e 'quit app "Claude"' >/dev/null 2>&1 || true
  echo "  (if Claude asks whether to quit while a task runs, click Quit)"
  for _ in $(seq 1 90); do claude_running || break; sleep 1; done
  claude_running && die "Claude didn't quit. Quit it with Cmd+Q and run this again."
  ok "Claude closed"
  REOPEN=1
}
backup_cfg() {
  mkdir -p "$DEST/backups"; chmod 700 "$DEST" "$DEST/backups"
  if [ -f "$CFG" ]; then
    BK="$("$PY" -I -c 'import sys,tempfile
print(tempfile.mkstemp(dir=sys.argv[1], prefix=sys.argv[2], suffix=".json")[1])' \
      "$DEST/backups" "claude_desktop_config.$(date +%Y%m%d-%H%M%S).")"
    cp "$CFG" "$BK"; chmod 600 "$BK"
    ok "Backed up the Claude config to $BK"
  fi
}
# One definition of the Desktop entry for both installation and inspection.
edit_cfg() {
  CFG="$CFG" NAME="$2" ACTION="$1" INST="$INST" SERVER_PY="$SERVER_PY" ENV_PREFIX="$ENV_PREFIX" \
  KEEP_COPY="$KEEP_COPY" OLD_NAME="$OLD_NAME" STAGE="$STAGE" BACKUP="${BK:-}" POLICY_SRC="$POLICY_SRC" TMUX_BIN="$TMUX_BIN" "$PY" -I - <<'PY'
import json, os, shutil, tempfile
from pathlib import Path

env = os.environ
p, inst = Path(env["CFG"]), Path(env["INST"])
name, action, old = env["NAME"], env["ACTION"], env["OLD_NAME"]
entry = {"command": "/usr/bin/python3", "args": ["-I", "-B", str(inst / env["SERVER_PY"])],
         "env": {f"{env['ENV_PREFIX']}_POLICY": str(inst / "policy.json")}}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SystemExit("Duplicate JSON keys in Claude config. Resolve them before installing.")
    return result


try:
    raw = p.read_bytes() if p.exists() else None
    cfg = json.loads(raw, object_pairs_hook=unique) if raw is not None else {}
    json.dumps(cfg, allow_nan=False)
except (ValueError, OSError):
    raise SystemExit("Cannot read the Claude config as JSON. Check the file and permissions.")
if not isinstance(cfg, dict) or not isinstance(cfg.setdefault("mcpServers", {}), dict):
    raise SystemExit("Claude config and mcpServers must be JSON objects.")
servers = cfg["mcpServers"]
if action == "validate":
    raise SystemExit(0)

if action in ("stage", "check"):
    expected = json.loads(Path(env["POLICY_SRC"]).read_bytes())
    if env["TMUX_BIN"]:
        expected["tmux"] = env["TMUX_BIN"]
    if action == "stage":
        (Path(env["STAGE"]) / "policy.json.tmp").write_text(json.dumps(expected, indent=2) + "\n")
        raise SystemExit(0)
    if name not in servers:
        print(f"  ! No {name} entry: run this script without --check")
    elif servers[name] != entry:
        print(f"  ! {name} entry differs: check command, args and env")
    else:
        print(f"  ✓ {name} entry present")
    if inst.is_dir():
        try:
            actual = json.loads((inst / "policy.json").read_bytes())
        except (ValueError, OSError):
            raise SystemExit("Missing or unreadable installed policy.json.")
        if json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True):
            print("  ✓ Installed policy matches")
        else:
            print("  ! Installed policy differs: review before updating")
    raise SystemExit(0)


def check_directory(directory, server):
    if not directory.exists() and not directory.is_symlink():
        return
    managed = {server, "policy.json", "INSTALLED"}
    if directory.is_symlink() or not directory.is_dir() or any(
        f.name not in managed or f.is_symlink() or not f.is_file() for f in directory.iterdir()
    ):
        raise SystemExit(f"Unexpected contents in {directory}. Review before changing the installation.")


def publish(tmp):
    # Keep the previous directory outside the shell's disposable stage until the config commits.
    previous = None
    if inst.exists():
        previous = Path(tempfile.mkdtemp(dir=inst.parent, prefix=".previous-"))
        try:
            os.replace(inst, previous)
        except OSError:
            previous.rmdir()
            raise
    candidate = Path(env["STAGE"])
    try:
        os.replace(candidate, inst)
        try:
            os.replace(tmp, p)
        except OSError:
            os.replace(inst, candidate)
            raise
    except OSError:
        if previous:
            os.replace(previous, inst)
        raise
    if previous:
        try:
            shutil.rmtree(previous)
        except OSError as exc:
            print(f"  ! Installed, but could not clean up {previous}: {exc.strerror}")


if action == "set":
    check_directory(inst, env["SERVER_PY"])
    check_directory(inst.parent / old, "mac_ops_server.py")
    what = "unchanged" if servers.get(name) == entry else ("replaced" if name in servers else "added")
    servers[name] = entry
    migrated = old in servers
    servers.pop(old, None)
else:
    if env["KEEP_COPY"] != "1":
        check_directory(inst, env["SERVER_PY"])
    what = "removed" if name in servers else "was not there"
    servers.pop(name, None)
if raw != (Path(env["BACKUP"]).read_bytes() if env["BACKUP"] else None):
    raise SystemExit("Claude config changed since backup. Retry after closing Claude.")
p.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".cfg-")
try:
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2, allow_nan=False)
        f.write("\n")
    if json.loads(Path(tmp).read_bytes()) != cfg:
        raise SystemExit("Could not verify the new Claude config.")
    if action == "set":
        publish(tmp)
    else:
        os.replace(tmp, p)
finally:
    Path(tmp).unlink(missing_ok=True)
print(f"  ✓ {name} entry {what}")
if action == "set" and migrated:
    print(f'  ✓ the old "{old}" entry is gone')
PY
}
has_entry() {  # has_entry NAME: is there such an entry in the Claude config?
  CFG="$CFG" NAME="$1" "$PY" -I -c 'import json,os,sys
try:
    s = json.load(open(os.environ["CFG"])).get("mcpServers", {})
except (FileNotFoundError, ValueError):
    s = {}
sys.exit(0 if os.environ["NAME"] in s else 1)'
}
old_install() {  # what is left of Mac Ops (0.6 and before); changes nothing
  local any=0
  has_entry "$OLD_NAME" && { warn "Old $OLD_TITLE entry \"$OLD_NAME\" in the Claude config: installing replaces it"; any=1; }
  [ -d "$OLD_INST" ] && { warn "Old $OLD_TITLE copy at $OLD_INST: installing removes it"; any=1; }
  [ -d "$OLD_STATE" ] && { ok "Old $OLD_TITLE state (audit log): $OLD_STATE. Kept; delete it when you no longer need it"; any=1; }
  if [ -n "$TMUX_BIN" ] && "$TMUX_BIN" -L "$OLD_SOCKET" ls >/dev/null 2>&1; then
    warn "tmux sessions on the old socket '$OLD_SOCKET' ($OLD_TITLE used it; not touched): tmux -L $OLD_SOCKET ls"; any=1
  fi
  [ "$any" = 1 ] || ok "No old $OLD_TITLE install"
}

# ------------------------------------------------------------------ --check --
if [ "$MODE" = check ]; then
  say "Checking $TITLE (no changes)"
  ok "Python: $PY ($("$PY" -I -c 'import platform; print(platform.python_version())'))"
  [ -n "$TMUX_BIN" ] && ok "tmux: $TMUX_BIN ($("$TMUX_BIN" -V))" || warn "No tmux: sessions need it (brew install tmux)"
  ok "policy: $POLICY_SRC"
  ok "protected folders (never writable in the fence): $PROTECTED"
  say "Installed copy ($INST)"
  if [ ! -d "$INST" ]; then
    warn "Not installed yet: run this script without --check"
  else
    if cmp -s "$HERE/$SERVER_PY" "$INST/$SERVER_PY"; then ok "$SERVER_PY matches this folder"
    else warn "$SERVER_PY differs from this folder: review (git diff), then re-run without --check"; fi
    [ -f "$INST/INSTALLED" ] && ok "installed from: $(cat "$INST/INSTALLED")"
  fi
  say "Claude config"
  edit_cfg check "$NAME"
  say "State ($STATE)"
  [ -f "$STATE/audit.jsonl" ] && ok "Audit log: $STATE/audit.jsonl ($(wc -l < "$STATE/audit.jsonl" | tr -d ' ') lines)" || ok "Audit log: created on first use"
  CPID="$("$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("pid",""))' "$STATE/caffeinate.json" 2>/dev/null || true)"
  if [ -n "$CPID" ] && ps -p "$CPID" -o comm= 2>/dev/null | grep -q caffeinate; then ok "keep_awake: on (caffeinate pid $CPID)"; else ok "keep_awake: off"; fi
  if [ -n "$TMUX_BIN" ] && "$TMUX_BIN" -L "$SOCKET" ls >/dev/null 2>&1; then
    ok "sessions (tmux -L $SOCKET attach -t <name>):"; "$TMUX_BIN" -L "$SOCKET" ls | sed 's/^/      /'
  else
    ok "sessions: none"
  fi
  say "Old $OLD_TITLE install (0.6 and before)"
  old_install
  exit 0
fi

# ----------------------------------------------------------------- --remove --
if [ "$MODE" = remove ]; then
  if [ "$KEEP_COPY" = 0 ] && [ -d "$INST" ]; then
    warn "Other clients using $INST will lose this server on restart. To detach Claude only, use --remove --keep-copy."
  fi
  quit_claude
  say "Removing the $NAME entry"
  backup_cfg
  edit_cfg remove "$NAME"
  if [ -d "$INST" ]; then
    if [ "$KEEP_COPY" = 1 ]; then
      ok "Kept $INST for other clients"
    else
      rm -f "$INST/$SERVER_PY" "$INST/policy.json" "$INST/INSTALLED"
      rmdir "$INST"
      ok "Removed $INST"
    fi
  fi
  ok "Kept $STATE (audit log, job results). Running tmux sessions are not touched: tmux -L $SOCKET ls"
  { has_entry "$OLD_NAME" || [ -d "$OLD_INST" ]; } && warn "An old $OLD_TITLE install is still there (bash install.sh --check shows it); not touched"
  exit 0
fi

# ------------------------------------------------------------------ install --
say "Checks"
edit_cfg validate "$NAME"
ok "Python: $PY ($("$PY" -I -c 'import platform; print(platform.python_version())'))"
[ -n "$TMUX_BIN" ] && ok "tmux: $TMUX_BIN" || warn "No tmux: the session tools will refuse until you brew install tmux"

if [ "$TESTS" = 1 ]; then
  say "Tests"
  if [ -z "$TMUX_BIN" ]; then
    warn "Skipped: they need tmux"
  elif (cd "$HERE" && PATH="$(dirname "$TMUX_BIN"):$PATH" "$PY" -B -m unittest discover -s tests >"${TMPDIR:-/tmp}/$NAME-tests.log" 2>&1); then
    ok "$(tail -n 1 "${TMPDIR:-/tmp}/$NAME-tests.log")"
  else
    tail -n 30 "${TMPDIR:-/tmp}/$NAME-tests.log"
    die "Tests failed (above; full log ${TMPDIR:-/tmp}/$NAME-tests.log). Nothing was installed."
  fi
fi

quit_claude
edit_cfg validate "$NAME"
say "Checking the candidate for $INST"
mkdir -p "$DEST"; chmod 700 "$DEST"
STAGE="$(mktemp -d "$DEST/.candidate-XXXXXXXX")"
install -m 444 "$HERE/$SERVER_PY" "$STAGE/$SERVER_PY"
edit_cfg stage "$NAME"
install -m 444 "$STAGE/policy.json.tmp" "$STAGE/policy.json"; rm -f "$STAGE/policy.json.tmp"
GITSHA="$(GIT_OPTIONAL_LOCKS=0 git -C "$HERE" rev-parse --short=12 HEAD 2>/dev/null || echo 'no-git')"
DIRTY=clean; [ -n "$(GIT_OPTIONAL_LOCKS=0 git -C "$HERE" status --porcelain -- "$SERVER_PY" policy.json 2>/dev/null)" ] && DIRTY=dirty
printf 'commit %s %s %s sha256:%s at %s\n' "$GITSHA" "$DIRTY" "$SERVER_PY" \
  "$(shasum -a 256 "$STAGE/$SERVER_PY" | cut -c1-12)" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$STAGE/INSTALLED.tmp"
install -m 444 "$STAGE/INSTALLED.tmp" "$STAGE/INSTALLED"; rm -f "$STAGE/INSTALLED.tmp"
[ "$DIRTY" = dirty ] && warn "Installed from uncommitted files (git status): commit them so the history shows what runs"
printf '%s\n%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | env "${ENV_PREFIX}_POLICY=$STAGE/policy.json" "$PY" -I -B "$STAGE/$SERVER_PY" 2>"$STAGE/.server-errors" \
  | NAME="$NAME" "$PY" -I -c 'import json,os,sys; r=[json.loads(x) for x in sys.stdin]; assert r[0]["result"]["serverInfo"]["name"]==os.environ["NAME"]; print(len(r[1]["result"]["tools"]))' \
  > "$STAGE/.handshake" 2>&1 || die "Candidate failed the MCP handshake. Check the server and policy."
ok "Candidate; the server answers with $(cat "$STAGE/.handshake") tools"; rm -f "$STAGE/.handshake" "$STAGE/.server-errors"
SANDBOX_FAIL="$("$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sandbox_fail", "refuse"))' "$STAGE/policy.json")"
if ST="$(env "${ENV_PREFIX}_POLICY=$STAGE/policy.json" "$PY" -I -B "$STAGE/$SERVER_PY" --selftest 2>&1)"; then
  ok "The fence (macOS sandbox) works here. $ST"
elif [ "$ST" = "Sandbox unverified (self-test disabled)" ]; then
  warn "$ST. Enable sandbox_selftest before relying on the fence."
elif [ "$SANDBOX_FAIL" = unsandboxed ]; then
  warn "The sandbox self-test failed: $ST. Shell commands will run UNSANDBOXED (policy sandbox_fail: unsandboxed)."
else
  warn "The sandbox self-test failed: $ST. Ordinary shell commands will be refused until it passes (policy sandbox_fail: refuse). PDF reads also require a working fence. Claude can show why with status."
fi

say "Adding the server to the Claude desktop config"
backup_cfg
edit_cfg set "$NAME"
STAGE=""
if [ -d "$OLD_INST" ] && [ "$(basename "$OLD_INST")" = "$OLD_NAME" ]; then          # that folder only
  rm -f "$OLD_INST/mac_ops_server.py" "$OLD_INST/policy.json" "$OLD_INST/INSTALLED"
  rmdir "$OLD_INST"
  ok "Removed the old $OLD_TITLE copy at $OLD_INST"
fi
if [ -d "$OLD_STATE" ]; then
  ok "Kept the old $OLD_TITLE state folder, with its audit log: $OLD_STATE (delete it when you no longer need it)"
fi
if [ -n "$TMUX_BIN" ] && "$TMUX_BIN" -L "$OLD_SOCKET" ls >/dev/null 2>&1; then
  warn "tmux sessions still run on the old socket '$OLD_SOCKET' ($OLD_TITLE's; not touched): tmux -L $OLD_SOCKET ls"
fi

say "Done"
echo "  No server prompts. Check status for the current sandbox policy and optional guards."
echo "  Defaults allow network access and edits to your work. The caller can request an unsandboxed"
echo "  shell with a logged reason, independently of the self-test. The server does not verify consent."
echo "  Watch Claude's sessions: tmux -L $SOCKET ls    then    tmux -L $SOCKET attach -t <name>   (detach: Ctrl-b d)"
echo "  Audit log: $STATE/audit.jsonl"
[ "${REOPEN:-0}" = 1 ] || echo "  Restart Claude (Cmd+Q, then open it) to load the server."
