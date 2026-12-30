"""Installer-only configuration and directory transaction. Never copied to the server."""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise SystemExit("Duplicate JSON keys. Check the Claude config and policy files.")
    return result


def read_policy(path):
    try:
        policy = json.loads(path.read_bytes(), object_pairs_hook=unique)
    except (ValueError, OSError, RecursionError):
        raise SystemExit("Missing or unreadable policy JSON.") from None
    if not isinstance(policy, dict):
        raise SystemExit("Expected a policy object.")
    return policy


def check_directory(directory, server):
    if not directory.exists() and not directory.is_symlink():
        return
    managed = {server, "policy.json", "INSTALLED"}
    if (
        directory.is_symlink()
        or not directory.is_dir()
        or any(f.name not in managed or f.is_symlink() or not f.is_file() for f in directory.iterdir())
    ):
        raise SystemExit(f"Unexpected contents in {directory}. Review before changing the installation.")


def publish(inst, candidate, tmp, config):
    # Keep the previous directory outside the shell's disposable stage until the config commits.
    previous = None
    if inst.exists():
        previous = Path(tempfile.mkdtemp(dir=inst.parent, prefix=".previous-"))
        try:
            os.replace(inst, previous)
        except OSError:
            previous.rmdir()
            raise
    try:
        os.replace(candidate, inst)
        try:
            os.replace(tmp, config)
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


def read_config(p):
    try:
        raw = p.read_bytes() if p.exists() else None
        cfg = json.loads(raw, object_pairs_hook=unique) if raw is not None else {}
        json.dumps(cfg, allow_nan=False)
    except (ValueError, OSError):
        raise SystemExit("Cannot read the Claude config as JSON. Check the file and permissions.")
    if not isinstance(cfg, dict) or not isinstance(cfg.setdefault("mcpServers", {}), dict):
        raise SystemExit("Claude config and mcpServers must be JSON objects.")
    return raw, cfg


def check_sessions(tmux, socket):
    if not tmux:
        print("  ! sessions: unavailable (tmux missing)")
        return
    try:
        result = subprocess.run([tmux, "-L", socket, "ls"], capture_output=True, timeout=5)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print("  ! sessions: unavailable")
        return
    if not result.returncode:
        print(f"  sessions (tmux -L {socket} attach -t <name>):")
        print(result.stdout.decode("utf-8", "replace").rstrip())
        return
    message = result.stderr.strip()
    if result.returncode == 1 and (
        message.startswith(b"no server running on ")
        or message == b"no sessions"
        or (message.startswith(b"error connecting to ") and message.endswith(b"(No such file or directory)"))
    ):
        print("  sessions: none")
    else:
        print("  ! sessions: unavailable")


def check_awake(state):
    try:
        data = json.loads((state / "caffeinate.json").read_bytes())
        if data == {}:
            return "off"
        pid = data["pid"]
        if type(pid) is not int or pid <= 0:
            return "unavailable"
    except FileNotFoundError:
        return "off"
    except (ValueError, KeyError, TypeError, OSError):
        return "unavailable"
    try:
        proc = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "comm="], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    if proc.returncode:
        return "off" if proc.returncode == 1 and not proc.stderr else "unavailable"
    return f"on (pid {pid})" if os.path.basename(proc.stdout.strip()) == b"caffeinate" else "off"


def inspect_installation(actual, name, tmux):
    try:
        state = Path(actual.get("state_dir", f"~/.local/state/{name}")).expanduser()
        socket = actual.get("tmux_socket", name)
        folders = actual.get("protected_folders", [])
        if not isinstance(socket, str) or not isinstance(folders, list):
            raise TypeError
        protected = ", ".join(str(Path(folder).expanduser()) for folder in folders)
    except (TypeError, RuntimeError):
        raise SystemExit("Cannot inspect installed policy settings.") from None
    print(f"  Installed protected folders: {protected or 'none'}")
    print(f"  Installed state: {state}")
    try:
        with (state / "audit.jsonl").open("rb") as log:
            print(f"  Audit log: {sum(1 for _ in log)} lines")
    except FileNotFoundError:
        print("  Audit log: created on first use")
    except OSError:
        print("  ! Audit log: unavailable")
    print(f"  keep_awake: {check_awake(state)}")
    check_sessions(tmux, socket)


def main(env):
    p, inst = Path(env["CFG"]), Path(env["INST"])
    name, action, old = env["NAME"], env["ACTION"], env["OLD_NAME"]
    entry = {
        "command": "/usr/bin/python3",
        "args": ["-I", "-B", str(inst / env["SERVER_PY"])],
        "env": {f"{env['ENV_PREFIX']}_POLICY": str(inst / "policy.json")},
    }
    raw, cfg = read_config(p)
    servers = cfg["mcpServers"]
    if action == "validate":
        read_policy(Path(env["POLICY_SRC"]))
        return

    if action in ("stage", "check"):
        expected = read_policy(Path(env["POLICY_SRC"]))
        if env["TMUX_BIN"]:
            expected["tmux"] = env["TMUX_BIN"]
        if action == "stage":
            (Path(env["STAGE"]) / "policy.json.tmp").write_text(json.dumps(expected, indent=2) + "\n")
            return
        if name not in servers:
            print(f"  ! No {name} entry: run this script without --check")
        elif servers[name] != entry:
            print(f"  ! {name} entry differs: check command, args and env")
        else:
            print(f"  ✓ {name} entry present")
        if inst.is_dir():
            actual = read_policy(inst / "policy.json")
            if json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True):
                print("  ✓ Installed policy matches")
            else:
                print("  ! Installed policy differs: review before updating")
            inspect_installation(actual, name, env["TMUX_BIN"])
        return
    if action not in ("set", "remove"):
        raise SystemExit("Unknown installer action.")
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
            publish(inst, Path(env["STAGE"]), tmp, p)
        else:
            os.replace(tmp, p)
    finally:
        Path(tmp).unlink(missing_ok=True)
    print(f"  ✓ {name} entry {what}")
    if action == "set" and migrated:
        print(f'  ✓ the old "{old}" entry is gone')


if __name__ == "__main__":
    main(os.environ)
