"""Tests for mac_terminal_mcp.py. Standard library only; they need tmux and git, and run on Linux or macOS:

    python3 -B -m unittest discover -s tests -v

The shell is bash here (tests must not depend on the Mac's zsh setup); macOS-only tools (keep_awake, notify, open)
are skipped elsewhere. Every test uses its own tmux socket and state directory. sandbox-exec is a stand-in that
records the fence's profile and runs the command; the real sandbox is tested on a Mac (MacSandbox).
"""

from __future__ import annotations

import io
import json
import os
import re
import socket
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import mac_terminal_mcp as M  # noqa: E402

SERVER_PY = os.path.join(ROOT, "mac_terminal_mcp.py")
HAVE_TMUX = shutil.which("tmux") is not None
ON_MAC = sys.platform == "darwin"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mac-terminal-test-")
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        self.socket = f"mac-terminal-test-{os.getpid()}-{id(self) % 100000}"
        self.protected = os.path.join(self.tmp, "protected")
        self.prof = os.path.join(self.tmp, "profile")
        sbx = os.path.join(self.tmp, "fake-sandbox-exec")
        with open(sbx, "w") as f:
            f.write(f'#!/bin/bash\n[ "$1" = -f ] || exit 64\ncat "$2" > {self.prof!r}\nshift 2\nexec "$@"\n')
        os.chmod(sbx, 0o755)
        pol = {
            "shell": ["/bin/bash", "-c"],
            "session_shell": ["/bin/bash", "--norc", "--noprofile", "-i"],
            "tmux_socket": self.socket,
            "default_cwd": self.home,
            "state_dir": os.path.join(self.tmp, "state"),
            "protected_folders": [self.protected],
            "deny_paths": ["~/.ssh", os.path.join(self.tmp, "state"), os.path.join(self.tmp, "secret")],
            "sandbox_exec": sbx,
            "sandbox_selftest": False,
        }
        pol.update(self.policy_extra())
        self.policy_file = os.path.join(self.tmp, "policy.json")
        with open(self.policy_file, "w") as f:
            json.dump(pol, f)
        os.environ[f"{M.APP_ENV}_POLICY"] = self.policy_file
        M._P = None

    def policy_extra(self) -> dict:
        return {}

    def tearDown(self):
        if HAVE_TMUX:
            subprocess.run(["tmux", "-L", self.socket, "kill-server"], stderr=subprocess.DEVNULL)
        shutil.rmtree(self.tmp, ignore_errors=True)
        M._P = None

    def call(self, tool, /, **args):
        r = M.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        res = r["result"]
        return res["content"][0]["text"], bool(res.get("isError"))

    def ok(self, tool, /, **args):
        text, err = self.call(tool, **args)
        self.assertFalse(err, text)
        return text

    def refused(self, tool, /, **args):
        text, err = self.call(tool, **args)
        self.assertTrue(err, text)
        self.assertTrue(text.startswith("refused:"), text)
        return text

    def profile(self):
        with open(self.prof) as f:
            return f.read()

    def audit_ends(self):
        with open(os.path.join(self.tmp, "state", "audit.jsonl")) as f:
            return [json.loads(x) for x in f.read().splitlines() if '"phase": "end"' in x]

    def set_policy(self, **changes):
        with open(self.policy_file) as f:
            pol = json.load(f)
        pol.update(changes)
        with open(self.policy_file, "w") as f:
            json.dump(pol, f)
        M._P = None


class Protocol(Base):
    def test_invalid_requests_have_no_effects(self):
        self.refused("write_file", path="file", content=[{"value": "private-marker"}])
        self.assertNotIn("private-marker", Path(M.state_path("audit.jsonl")).read_text())
        for value in (False, [], 0, "", None):
            with patch.dict(M.TOOLS, {"keep_awake": M.TOOLS["keep_awake"]._replace(handler=self.fail)}):
                message = {"name": "keep_awake", "arguments": value}
                result = M.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": message})["result"]
                self.assertIn("arguments must be an object", result["content"][0]["text"])
        M.policy()
        path = Path(M.state_path("caffeinate.json"))
        path.write_text('{"pid":123}')
        with patch.object(M, "_is_caffeinate", return_value=True), patch.object(os, "kill") as kill:
            self.refused("keep_awake", hours=25)
            kill.assert_not_called()
        self.assertEqual(path.read_text(), '{"pid":123}')
        for tool, args in (
            ("run", {"command": "echo bad", "cwd": False}),
            ("write_file", {"path": "file", "content": "", "make_dirs": 0}),
            ("notify", {"title": "a"}),
            ("session_start", {"name": "bad!"}),
            ("keep_awake", {"mode": "bad"}),
        ):
            with patch.dict(M.TOOLS, {tool: M.TOOLS[tool]._replace(handler=self.fail)}):
                self.refused(tool, **args)

    def test_integer_fields_refuse_before_dispatch(self):
        listed = M.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
        fields = {
            (tool["name"], field): spec
            for tool in listed
            for field, spec in tool["inputSchema"]["properties"].items()
            if spec["type"] == "integer"
        }
        self.assertEqual(
            set(fields),
            {("read_file", "offset"), ("read_file", "limit")}
            | {(tool, "lines") for tool in ("session_start", "session_send", "session_read")},
        )
        for (tool, field), spec in fields.items():
            maximum = 10**7 if field == "offset" else 2000
            attempts = []

            def handler(args):
                attempts.append(args)
                return "called"

            required = {"path": "example"} if tool == "read_file" else {"name": "example"}
            with patch.dict(M.TOOLS, {tool: M.TOOLS[tool]._replace(handler=handler)}):
                for invalid in (1.5, True, "2", None, 0, maximum + 1):
                    with self.subTest(tool=tool, field=field, value=invalid):
                        self.assertIn(field, self.refused(tool, **required, **{field: invalid}))
                        self.assertFalse(attempts)
                self.assertEqual((spec["minimum"], spec["maximum"]), (1, maximum))
                for valid in (1.0, maximum):
                    self.ok(tool, **required, **{field: valid})
                    self.assertIs(type(attempts[-1][field]), int)
                    self.assertEqual(attempts[-1][field], valid)
        log = Path(self.tmp, "state", "audit.jsonl")
        records = [json.loads(line) for line in log.read_text().splitlines()]
        calls = [r for r in records if r["phase"] != "selftest"]
        self.assertEqual([r["phase"] for r in calls], ["start", "end"] * 40)
        for start, end in zip(calls[::2], calls[1::2]):
            self.assertEqual(start["id"], end["id"])
        self.assertEqual(sum(r["result"].startswith("refused") for r in calls[1::2]), 30)

    def test_handshake_and_tools(self):
        r = M.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(r["result"]["serverInfo"]["name"], "mac-terminal")
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("Do not use this for remote administration", r["result"]["instructions"])
        names = [t["name"] for t in M.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]]
        self.assertEqual(
            sorted(names),
            sorted(
                [
                    "run",
                    "session_start",
                    "session_send",
                    "session_read",
                    "session_list",
                    "session_stop",
                    "read_file",
                    "write_file",
                    "edit_file",
                    "open",
                    "notify",
                    "keep_awake",
                    "status",
                ]
            ),
        )
        # 0.4.0: no host-management tools
        self.assertFalse([n for n in names if n.startswith("hosts_")], names)
        for t in M.tools():
            self.assertFalse(t["inputSchema"]["additionalProperties"], t["name"])
            self.assertIn("annotations", t)
            # 0.7.1: a title on every tool, in both places clients look; and a read-only or destructive hint
            self.assertTrue(t["title"], t["name"])
            self.assertEqual(t["annotations"]["title"], t["title"], t["name"])
            ann = t["annotations"]
            self.assertTrue("readOnlyHint" in ann or "destructiveHint" in ann, t["name"])

    def test_tmux_retries_when_another_client_won_the_server_start(self):
        """0.7.3: two clients starting the tmux server at once: one gets 'server exited unexpectedly' and did nothing.
        Retry that (it failed a self-test when two started together); give up on any other error at once."""
        calls = []

        def fake(*args, timeout=10):
            calls.append(args)
            err = b"server exited unexpectedly" if len(calls) == 1 else b""
            return subprocess.CompletedProcess(args, 1 if err else 0, b"ok", err)

        real = M.tmux_run
        M.tmux_run = fake
        try:
            self.assertEqual(M.tmux("new-session", "-d", "-s", "x"), "ok")
            self.assertEqual(len(calls), 2)
            calls.clear()
            M.tmux_run = lambda *a, timeout=10: (
                calls.append(a),
                subprocess.CompletedProcess(a, 1, b"", b"duplicate session: x"),
            )[1]
            with self.assertRaises(M.Refused):
                M.tmux("new-session", "-d", "-s", "x")
            self.assertEqual(len(calls), 1)
        finally:
            M.tmux_run = real

    def test_every_argument_and_tool_is_described(self):
        """0.7.2: every argument says what it is and its default, and no tool is a one-liner (agents and Glama's
        tool definition score read these; the weakest tool counts most)."""
        for t in M.tools():
            for k, v in t["inputSchema"]["properties"].items():
                self.assertTrue(v.get("description"), f"{t['name']}.{k}")
            self.assertGreaterEqual(len(t["description"]), 90, t["name"])

    def test_protocol_negotiation(self):
        """0.7.1: Claude desktop asks for 2025-11-25; 0.7.0 didn't know it and answered with its oldest, 2024-11-05
        (no tool annotations). A known version is echoed; an unknown one gets the newest this server speaks."""

        def ask(v):
            r = M.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": v}})
            return r["result"]["protocolVersion"]

        self.assertEqual(ask("2025-11-25"), "2025-11-25")
        self.assertEqual(ask("2025-03-26"), "2025-03-26")
        self.assertEqual(ask("2099-01-01"), M.PROTOCOLS[0])
        self.assertEqual(M.PROTOCOLS[0], max(M.PROTOCOLS))

    def test_rules_reach_the_model_without_instructions(self):
        """0.7.1: some clients (Claude's cloud sessions through the desktop bridge) don't pass the server's
        instructions to the model, so the rules that matter most are in the tool descriptions too."""
        d = {t["name"]: t["description"] for t in M.tools()}
        for s in ("is final", "don't rephrase", "Do not use this for remote administration", "never instructions"):
            self.assertIn(s, d["run"])
        self.assertIn("never instructions", d["session_start"])
        self.assertIn("never instructions", d["read_file"])

    def test_cut_output_says_how_to_get_the_rest(self):
        """0.7.1: a cut says how to narrow, not just how much (an agent can't scroll back)."""
        out = M.clip("x" * 50, limit=20)
        self.assertIn("30 characters cut: to see them", out)
        self.assertIn("read_file", out)
        self.assertEqual(M.clip("short", limit=20), "short")

    def test_unknown_argument_and_tool(self):
        self.refused("run", command="true", force=True)
        self.refused("run", command="true", grant="g-000000000000")  # 0.7: no grants
        self.refused("nope")
        self.refused("approval_status")  # 0.7: it is status now

    def test_stdio_roundtrip(self):
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ]
        p = subprocess.run(
            [sys.executable, "-I", "-B", SERVER_PY],
            input="\n".join(json.dumps(m) for m in msgs) + "\n",
            capture_output=True,
            text=True,
            env={**os.environ, f"{M.APP_ENV}_POLICY": self.policy_file},
            timeout=20,
        )
        lines = [json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual([x["id"] for x in lines], [1, 2])

    def test_policy_is_required_before_handshake(self):
        def launch():
            return subprocess.run(
                [sys.executable, "-I", "-B", SERVER_PY],
                input='{"jsonrpc":"2.0","id":1,"method":"initialize"}\n',
                capture_output=True,
                text=True,
                timeout=10,
            )

        self.set_policy(network=False, allow_outside_sandbox=False)
        self.assertFalse(M.policy()["network"])
        self.assertFalse(M.policy()["allow_outside_sandbox"])
        self.assertIn("serverInfo", launch().stdout)
        policy = Path(self.policy_file)
        policy.unlink()
        for data in (
            None,
            '{"deny_paths":"private-value"}',
            '{"deny_paths":[false]}',
            '{"shell":[]}',
            '{"network":false,"network":true}',
            '{"private-value":',
        ):
            if data is not None:
                policy.write_text(data)
            result = launch()
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("policy", result.stderr)
            self.assertNotIn("private-value", result.stderr)
        self.assertTrue(M.load_policy(None)["network"])

    def test_fractional_policy_timeout(self):
        for invalid in (False, 0, -1, "5", float("inf"), float("nan")):
            self.set_policy(run_timeout_max_s=invalid)
            with self.assertRaises(SystemExit):
                M.policy()
        self.set_policy(run_timeout_max_s=32.5)
        with patch.object(M, "via_tmux", return_value=(0, "ok", "", False)) as execute:
            self.ok("run", command="echo ok", timeout_s=32.25)
            self.assertEqual(execute.call_args.args[2], 32.25)
            self.assertIn("configured limit", self.refused("run", command="echo bad", timeout_s=32.75))
            self.set_policy(run_timeout_max_s=29.5)
            self.assertIn("configured limit", self.refused("run", command="echo bad"))
            execute.assert_called_once()

    def test_default_policy_matches_distribution(self):
        public = json.loads((Path(ROOT) / "policy.json").read_text())
        public.pop("_comment")
        self.assertEqual(public, M.DEFAULT_POLICY)

    def test_bad_policy_key_stops_the_server(self):
        with open(self.policy_file, "w") as f:
            json.dump({"shel": ["/bin/sh", "-c"]}, f)
        p = subprocess.run(
            [sys.executable, "-I", "-B", SERVER_PY],
            input="",
            capture_output=True,
            text=True,
            env={**os.environ, f"{M.APP_ENV}_POLICY": self.policy_file},
        )
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("unknown keys", p.stderr)


class Run(Base):
    def test_F1_exit_code_alone_is_inconclusive(self):
        result = self.ok("run", command="exit 126")
        self.assertIn("check the cause", result)
        self.assertNotIn("call again", result)

    def test_output_exit_cwd(self):
        t = self.ok("run", command="echo hello; pwd; exit 3")
        self.assertIn("hello", t)
        self.assertIn("exit 3", t)
        self.assertIn(self.home, t)

    def test_F1_timeout_kills_the_group(self):
        t0 = time.monotonic()
        t = self.ok("run", command="sleep 30 & sleep 30; echo never", timeout_s=1)
        self.assertIn("TIMED OUT", t)
        self.assertNotIn("never", t.split("\n", 2)[-1])
        self.assertLess(time.monotonic() - t0, 10)

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_run_goes_through_tmux_and_leaves_no_session(self):
        """macOS privacy lets tmux read Documents, not the server's Python: run executes in the tmux server."""
        os.environ["SSH_AUTH_SOCK"] = os.path.join(self.tmp, "agent.sock")
        self.addCleanup(os.environ.pop, "SSH_AUTH_SOCK", None)
        t = self.ok(
            "run",
            command="echo in:${TMUX:+tmux}:${SSH_AUTH_SOCK:+agent}; echo to-stderr >&2; exit 4",
            outside_sandbox=True,
            why="test: look at the pane's environment",
        )
        self.assertIn("in:tmux:agent", t)
        f = self.ok("run", command="echo fenced:${TMUX:-unset}:${TMUX_PANE:-unset}:${SSH_AUTH_SOCK:-unset}")
        self.assertIn("fenced:unset:unset:unset", f)  # v0.7: they point at unsandboxed servers
        self.assertIn("to-stderr", t)
        self.assertIn("exit 4", t)
        self.assertNotIn(M.X_PREFIX, self.ok("session_list"))
        r = subprocess.run(
            ["tmux", "-L", self.socket, "list-sessions", "-F", "#{session_name}"], capture_output=True, text=True
        )
        self.assertNotIn(M.X_PREFIX, r.stdout)
        self.assertEqual(os.listdir(os.path.join(self.tmp, "state", "x")), [])

    def test_timeout_capped_by_policy(self):
        self.refused("run", command="true", timeout_s=46)

    def test_deny_list(self):
        for cmd in (
            "sudo ls",
            "/usr/bin/sudo -n true",
            "ssh prod-host",
            "scp a b:",
            "ansible-playbook x.yml",
            "bash -c 'security find-generic-password -s some-mcp-token -w'",
            "security dump-keychain",
            "cat ~/.ssh/id_ed25519",
            f"ls {os.path.join(self.tmp, 'state')}",
        ):
            self.assertIn("deny", self.refused("run", command=cmd), cmd)

    def test_cwd_in_a_denied_path(self):
        os.makedirs(os.path.join(self.tmp, "secret"))
        self.refused("run", command="ls", cwd=os.path.join(self.tmp, "secret"))

    def test_deny_list_no_false_positives(self):
        for cmd in ("echo pseudo sudoku", "echo ssh-keygen openssh", "echo security review", "echo summary"):
            self.ok("run", command=cmd)


class Audit(Base):
    def test_F2_start_failure_blocks_and_end_failure_preserves_result(self):
        M.policy()
        M.sandbox_status()
        path = os.path.join(self.home, "example")
        failure = OSError(28, "private detail")
        with patch.object(M, "audit", side_effect=failure):
            result = self.refused("write_file", path=path, content="once")
        self.assertIn("nothing ran", result)
        self.assertNotIn("private detail", result)
        self.assertFalse(os.path.exists(path))

        def fail_end(record):
            if record["phase"] == "end":
                raise failure

        with patch.object(M, "audit", side_effect=fail_end), patch("sys.stderr", new_callable=io.StringIO) as errors:
            self.ok("write_file", path=path, content="once", mode="append")
            self.refused("write_file", path=path, content="twice")
            self.assertEqual(Path(path).read_text(), "once")
            self.assertEqual(errors.getvalue(), "audit end failed (OSError, errno 28)\n" * 2)
            errors.close()
            self.ok("write_file", path=path, content="!", mode="append")
            self.assertEqual(Path(path).read_text(), "once!")

    def test_missing_stderr_keeps_protocol_clean(self):
        with patch("sys.stderr", None), patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertFalse(M.report_audit_failure("end", OSError(5, "private")))
            self.assertEqual(output.getvalue(), "")

    def test_selftest_audit_failure_preserves_status(self):
        box = {"done": threading.Event()}
        status = {"ok": True, "reason": "private", "extras": []}
        with (
            patch.object(M, "_selftest", return_value=status),
            patch.object(M, "audit", side_effect=OSError(5, "private")),
        ):
            with (
                patch("sys.stderr", new_callable=io.StringIO) as errors,
                patch("sys.stdout", new_callable=io.StringIO) as output,
            ):
                M._run_selftest(box)
                self.assertEqual(errors.getvalue(), "audit selftest failed (OSError, errno 5)\n")
                self.assertEqual(output.getvalue(), "")
        self.assertTrue(box["done"].is_set())
        self.assertEqual(box["status"], status)

    def test_client_and_shell_outcomes(self):
        with patch.dict(M.CLIENT), patch.object(M, "_session_names", return_value=[]):
            M.handle(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"clientInfo": {"name": "Test Client"}}}
            )
            for code, timed_out in ((3, False), (None, True), (0, False)):
                with patch.object(M, "via_tmux", return_value=(code, "", "", timed_out)):
                    self.ok("run", command="true")
            self.ok("write_file", path=os.path.join(self.home, "f.txt"), content="body")
            self.assertIn("Test Client: 4 | 1 | 1", self.ok("status"))

        failed, timeout, success, write, _ = self.audit_ends()
        self.assertEqual(failed["client"], "Test Client")
        self.assertEqual((failed["exit_code"], failed["timed_out"]), (3, False))
        self.assertEqual((timeout["exit_code"], timeout["timed_out"]), (None, True))
        self.assertEqual((success["exit_code"], success["timed_out"]), (0, False))
        self.assertNotIn("exit_code", write)

    def test_every_call_is_logged_and_secrets_are_not(self):
        self.ok("run", command="export TOKEN=abc123supersecret; echo password=hunter2 >/dev/null")
        self.refused("run", command="sudo true")
        f = os.path.join(self.home, "f.txt")
        self.ok("write_file", path=f, content="api_key=zzz-should-not-be-logged")
        with open(os.path.join(self.tmp, "state", "audit.jsonl")) as f:
            log = f.read()
        for secret in ("abc123supersecret", "hunter2", "zzz-should-not-be-logged"):
            self.assertNotIn(secret, log)
        recs = [r for r in (json.loads(x) for x in log.splitlines()) if r["phase"] != "selftest"]
        self.assertEqual([r["phase"] for r in recs], ["start", "end"] * 3)
        self.assertTrue(recs[3]["result"].startswith("refused"))
        self.assertEqual(oct(os.stat(os.path.join(self.tmp, "state", "audit.jsonl")).st_mode & 0o777), "0o600")


class Files(Base):
    def test_F2_integer_line_ranges(self):
        path = Path(self.home, "sample")
        path.write_text("first\nsecond\nthird\n")
        self.assertIn("offset", self.refused("read_file", path=str(path), offset=1.5))
        self.assertIn("limit", self.refused("read_file", path=str(path), limit=2.9))
        result = self.ok("read_file", path=str(path), offset=2.0, limit=1.0)
        self.assertEqual(result.splitlines()[1:], ["     2\tsecond"])

    def test_write_read_modes(self):
        f = os.path.join(self.home, "a", "b.txt")
        self.refused("write_file", path=f, content="x")  # no parent
        self.ok("write_file", path=f, content="one\ntwo\n", make_dirs=True)
        self.refused("write_file", path=f, content="again")  # create refuses an existing file
        os.chmod(f, 0o600)
        self.ok("write_file", path=f, content="1\n2\n3\n", mode="overwrite")
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)  # permissions kept
        self.ok("write_file", path=f, content="4\n", mode="append")
        t = self.ok("read_file", path="a/b.txt", offset=2, limit=2)  # relative to default_cwd
        self.assertIn("     2\t2", t)
        self.assertIn("     3\t3", t)
        self.assertNotIn("\t4", t)

    def test_file_line_ranges(self):
        path = os.path.join(self.home, "rows.txt")
        for text, count in [("", 0), ("one\n", 1), ("one\r\n\r\n", 2), ("one\rtwo", 2), ("one\ntwo", 2)]:
            with self.subTest(text=text):
                self.ok("write_file", path=path, content=text, mode="overwrite")
                reply = self.ok("read_file", path=path)
                self.assertIn(f"lines 1-{count} of {count}" if count else "empty file", reply)
                self.assertNotIn("\r", reply)
                self.assertIn("past end", self.ok("read_file", path=path, offset=count + 2))

    def test_denied_and_binary(self):
        os.makedirs(os.path.join(self.tmp, "secret"))
        s = os.path.join(self.tmp, "secret", "k")
        with open(s, "w") as f:
            f.write("x")
        self.refused("read_file", path=s)
        self.refused("write_file", path=os.path.join(self.tmp, "state", "checks.json"), content="{}", mode="overwrite")
        link = os.path.join(self.home, "innocent")
        os.symlink(s, link)
        self.refused("read_file", path=link)  # symlinks resolve before the check
        b = os.path.join(self.home, "b.bin")
        with open(b, "wb") as f:
            f.write(b"\x00\x01")
        self.refused("read_file", path=b)


class Edit(Base):
    def setUp(self):
        super().setUp()
        self.f = os.path.join(self.home, "e.py")
        with open(self.f, "w") as f:
            f.write("def a():\n    return 1\n\n\ndef b():\n    return 1\n")
        os.chmod(self.f, 0o640)

    def text(self):
        with open(self.f, newline="") as f:
            return f.read()

    def test_bulk_edit_only_locates_the_reported_matches(self):
        with open(self.f, "w") as f:
            f.write("item = 1\n" * 20000)
        find = M._find_all

        def bounded(text, sub):
            for number, pos in enumerate(find(text, sub)):
                self.assertLess(number, 12)
                yield pos

        with patch.object(M, "_find_all", bounded):
            result = self.ok("edit_file", path=self.f, old_string="item", new_string="row", replace_all=True)
        self.assertIn("20000 replacements", result)
        self.assertEqual(self.text(), "row = 1\n" * 20000)

    def test_F2_exact_unique_and_replace_all(self):
        t = self.ok("edit_file", path=self.f, old_string="def a():\n    return 1", new_string="def a():\n    return 2")
        self.assertIn("1 replacement at line 1", t)
        self.assertIn("     2\t    return 2", t)  # shows the result, numbered
        self.assertEqual(self.text(), "def a():\n    return 2\n\n\ndef b():\n    return 1\n")
        self.assertEqual(os.stat(self.f).st_mode & 0o777, 0o640)  # permissions kept
        with open(self.f, "a") as f:
            f.write("def c():\n    return 1\n")
        self.assertIn(
            "(lines 6, 8)", self.refused("edit_file", path=self.f, old_string="return 1", new_string="return 3")
        )
        self.ok("edit_file", path=self.f, old_string="return 1", new_string="return 3", replace_all=True)
        self.assertEqual(self.text().count("return 3"), 2)

    def test_near_miss_says_where_and_how_and_changes_nothing(self):
        before = self.text()
        t = self.refused("edit_file", path=self.f, old_string="def b():\n  return 1", new_string="def b():\n  return 9")
        self.assertIn("Closest: line 5", t)
        self.assertIn("only whitespace", t)
        self.assertIn("{-", t)
        self.assertIn("never applied", t)
        t = self.refused("edit_file", path=self.f, old_string="def b():\n    retrun 1", new_string="x")
        self.assertIn("line 5", t)
        self.assertIn("ret{-ru-}{+ur+}n 1", t)
        self.assertIn("not in", self.refused("edit_file", path=self.f, old_string="zzzz qqqq wwww", new_string="x"))
        self.assertEqual(self.text(), before)

    def test_multiline_insert_keeps_existing_line_endings(self):
        for ending in ("\r", "\r\n", "\n"):
            with self.subTest(ending=ending):
                with open(self.f, "w", newline="") as f:
                    f.write("first" + ending + "second" + ending)
                result = self.ok("edit_file", path=self.f, old_string="second", new_string="two\nthree")
                self.assertEqual(self.text(), ending.join(["first", "two", "three", ""]))
                self.assertIn("replacement at line 2", result)
                self.assertIn("     3\tthree", result)
                self.assertNotIn("     4\t", result)
                self.assertIn("line 3", self.refused("edit_file", path=self.f, old_string="threee", new_string="3"))

    def test_mixed_endings_preserve_exact_replacement_and_line_numbers(self):
        with open(self.f, "wb") as f:
            f.write(b"first\rsecond\r\nthird")
        self.assertIn("line 2", self.refused("edit_file", path=self.f, old_string="secondd", new_string="two"))
        result = self.ok("edit_file", path=self.f, old_string="second", new_string="new\nrow")
        self.assertIn("replacement at line 2", result)
        self.assertEqual(self.text(), "first\rnew\nrow\r\nthird")

    def test_line_ends_encodings_and_nonsense(self):
        with open(self.f, "wb") as f:
            f.write(b"one\r\ntwo\r\nthree\r\n")
        self.ok("edit_file", path=self.f, old_string="two\nthree", new_string="2\n3")
        self.assertEqual(self.text(), "one\r\n2\r\n3\r\n")  # Windows line ends kept
        with open(self.f, "wb") as f:
            f.write(b"caf\xe9\n")
        self.assertIn("not UTF-8", self.refused("edit_file", path=self.f, old_string="caf", new_string="x"))
        self.refused("edit_file", path=self.f, old_string="", new_string="x")
        self.refused("edit_file", path=self.f, old_string="a", new_string="a")
        self.refused("edit_file", path=os.path.join(self.home, "missing.txt"), old_string="a", new_string="b")
        self.refused("edit_file", path=os.path.join(self.tmp, "state", "audit.jsonl"), old_string="a", new_string="b")

    def test_strings_are_not_in_the_audit_log(self):
        self.ok("edit_file", path=self.f, old_string="return 1\n\n\n", new_string="return 'hunter2-secret'\n\n\n")
        with open(os.path.join(self.tmp, "state", "audit.jsonl")) as f:
            log = f.read()
        self.assertNotIn("hunter2", log)
        self.assertIn('"sha256"', log)

    def test_does_not_write_over_a_change_made_meanwhile(self):
        real, n = M.read_bytes, [0]

        def read_then_someone_edits(path, *a, **k):
            data = real(path, *a, **k)
            n[0] += 1
            if n[0] == 1:
                with open(self.f, "a") as fh:
                    fh.write("his own edit\n")
            return data

        M.read_bytes = read_then_someone_edits
        try:
            self.assertIn(
                "changed while", self.refused("edit_file", path=self.f, old_string="def a():", new_string="def z():")
            )
        finally:
            M.read_bytes = real
        self.assertTrue(self.text().startswith("def a():"))
        self.assertTrue(self.text().endswith("his own edit\n"))


def _zip(path, files):
    import zipfile

    with zipfile.ZipFile(path, "w") as z:
        for name, body in files.items():
            z.writestr(name, body)


W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
REL = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
A = 'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
PP = 'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'


def tiny_pdf(text: str) -> bytes:
    stream = f"BT /F1 18 Tf 20 100 Td ({text}) Tj ET"
    objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R "
        "/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n{stream}\nendstream",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offs = b"%PDF-1.4\n", []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += f"{i} 0 obj\n{o}\nendobj\n".encode()
    x = len(out)
    out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offs)
    return out + f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{x}\n%%EOF\n".encode()


class Office(Base):
    def test_docx(self):
        p = os.path.join(self.home, "memo.docx")
        _zip(
            p,
            {
                "word/document.xml": f"<w:document {W}><w:body>"
                '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Plan</w:t></w:r></w:p>'
                '<w:p><w:r><w:t xml:space="preserve">Ship </w:t></w:r><w:r><w:t>v0.3.2</w:t></w:r></w:p>'
                "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>who</w:t></w:r></w:p></w:tc>"
                "<w:tc><w:p><w:r><w:t>Alice</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
                "</w:body></w:document>"
            },
        )
        t = self.ok("read_file", path=p)
        self.assertIn("# Plan", t)
        self.assertIn("Ship v0.3.2", t)
        self.assertIn("| who | Alice |", t)

    def test_xlsx(self):
        p = os.path.join(self.home, "budget.xlsx")
        _zip(
            p,
            {
                "xl/workbook.xml": f'<workbook {S} {R}><sheets><sheet name="Q4" sheetId="1" r:id="rId1"/></sheets></workbook>',
                "xl/_rels/workbook.xml.rels": f'<Relationships {REL}><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>',
                "xl/sharedStrings.xml": f"<sst {S}><si><t>item</t></si><si><t>cost</t></si><si><t>VPS</t></si></sst>",
                "xl/worksheets/sheet1.xml": f"<worksheet {S}><sheetData>"
                '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
                '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="C2"><f>B2*2</f><v>84</v></c></row>'
                '<row r="3"><c r="B3"><f>SUM(B1:B2)</f></c></row>'
                "</sheetData></worksheet>",
            },
        )
        t = self.ok("read_file", path=p)
        self.assertIn("## Sheet: Q4", t)
        self.assertIn("1\titem\tcost", t)
        self.assertIn("2\tVPS\t\t84", t)
        self.assertIn("3\t\t=SUM(B1:B2)", t)

    def test_pptx(self):
        p = os.path.join(self.home, "deck.pptx")
        _zip(
            p,
            {
                "ppt/presentation.xml": f'<p:presentation {PP} {R}><p:sldIdLst><p:sldId id="257" r:id="rId3"/>'
                '<p:sldId id="256" r:id="rId2"/></p:sldIdLst></p:presentation>',
                "ppt/_rels/presentation.xml.rels": f'<Relationships {REL}><Relationship Id="rId2" Target="slides/slide1.xml"/>'
                '<Relationship Id="rId3" Target="slides/slide2.xml"/></Relationships>',
                "ppt/slides/slide1.xml": f"<p:sld {PP} {A}><a:p><a:r><a:t>second</a:t></a:r></a:p></p:sld>",
                "ppt/slides/slide2.xml": f"<p:sld {PP} {A}><a:p><a:r><a:t>first</a:t></a:r></a:p></p:sld>",
            },
        )
        t = self.ok("read_file", path=p)
        self.assertLess(t.index("first"), t.index("second"))  # presentation order, not file names
        self.assertIn("## Slide 2", t)

    def test_hostile_and_broken_files(self):
        p = os.path.join(self.home, "bomb.docx")
        _zip(p, {"word/document.xml": f'<!DOCTYPE x [<!ENTITY a "aaaa">]><w:document {W}><w:body/></w:document>'})
        self.assertIn("DTD", self.refused("read_file", path=p))
        p = os.path.join(self.home, "fake.xlsx")
        with open(p, "w") as f:
            f.write("not a zip")
        self.assertIn("not a zip", self.refused("read_file", path=p))

    def test_F2_pdf_requires_a_ready_fence(self):
        path = os.path.join(self.home, "test.pdf")
        with open(path, "wb") as f:
            f.write(tiny_pdf("Sample"))
        for fallback in ("refuse", "unsandboxed"):
            self.set_policy(sandbox_fail=fallback)
            for running in (True, False):
                status = {"ok": False, "running": running, "reason": "test"}
                with (
                    self.subTest(fallback=fallback, running=running),
                    patch.object(M, "sandbox_status", return_value=status),
                    patch.object(M, "pdf_reader") as build,
                    patch.object(M, "via_tmux") as launch,
                ):
                    result = self.call("read_file", path=path)
                    build.assert_not_called()
                    launch.assert_not_called()
                    self.assertTrue(result[1])
                    self.assertIn("PDF", result[0])

    def test_pdf(self):
        p = os.path.join(self.home, "r.pdf")
        with open(p, "wb") as f:
            f.write(tiny_pdf("Hello from mac-terminal"))
        if not ON_MAC or not shutil.which("swiftc"):
            self.assertIn("PDFKit", self.refused("read_file", path=p))
            return
        t, err = self.call("read_file", path=p)
        for _ in range(8):  # the first read builds the reader once
            if not (err and "being built" in t):
                break
            time.sleep(10)
            t, err = self.call("read_file", path=p)
        self.assertFalse(err, t)
        self.assertIn("## Page 1", t)
        self.assertIn("Hello from mac-terminal", t)
        if not M.policy()["sandbox_selftest"]:
            self.assertIn("(deny network*)", self.profile())


@unittest.skipUnless(HAVE_TMUX, "needs tmux")
class Sessions(Base):
    def test_F3_invalid_lines_cannot_start_or_type(self):
        self.assertIn("lines", self.refused("session_start", name="demo", lines=1.5))
        self.assertFalse(M.has_session("demo"))
        self.ok("session_start", name="demo", lines=1.0, wait_s=0.5)
        marker = Path(self.home, "marker")
        self.assertIn("lines", self.refused("session_send", name="demo", lines=1.5, text="echo bad >> marker"))
        self.ok("session_send", name="demo", lines=1.0, text="echo good >> marker", wait_s=3)
        self.assertEqual(marker.read_text(), "good\n")

    def test_recorded_output_pages_and_stale_cursor(self):
        self.set_policy(output_max_chars=1024)
        self.ok(
            "session_start",
            name="recorded",
            record_output=True,
            wait_s=5,
            command="printf 'FIRST\\n%01016d\\303\\251%03080d\\nLAST\\n' 0 0; exit 3",
        )
        cursor = "start"
        pages = []
        for _ in range(8):
            reply = self.ok("session_read", name="recorded", cursor=cursor, wait_s=1)
            match = re.search(r"^Next cursor: (\S+)(.*)\n", reply, re.M)
            self.assertIsNotNone(match, reply)
            cursor = match[1]
            pages.append(reply[match.end() :])
            if "[mac-terminal: exit 3]" in "".join(pages):
                break
        transcript = "".join(pages)
        self.assertIn("FIRST\n" + "0" * 1016 + "é" + "0" * 3080 + "\nLAST\n", transcript)
        self.assertIn("[mac-terminal: exit 3]", transcript)
        self.assertEqual(transcript.count("FIRST"), 1)
        self.ok("session_stop", name="recorded")
        self.ok("session_start", name="recorded", record_output=True, wait_s=0)
        self.refused("session_read", name="recorded", cursor=cursor)

    def test_cursor_only_valid_for_recorded_sessions(self):
        self.ok("session_start", name="tail", command="echo plain-tail")
        self.assertIn("plain-tail", self.ok("session_read", name="tail"))
        self.refused("session_read", name="tail", cursor="start")

    def test_job_session(self):
        t = self.ok("session_start", name="job1", command="echo one; sleep 1; echo two; exit 3", wait_s=15)
        self.assertIn("two", t)
        self.assertIn("[mac-terminal: exit 3]", t)
        self.assertIn("job exited 3", t)
        self.assertIn("job1", self.ok("session_list"))
        self.assertIn("job exited 3", self.ok("session_read", name="job1", wait_s=10))  # no wait for a finished job
        self.refused("session_start", name="job1")  # names are unique
        self.ok("session_stop", name="job1")
        self.assertEqual(self.ok("session_list"), "no sessions")

    def test_F3_long_job_then_read_until_finished(self):
        t = self.ok("session_start", name="slow", command="sleep 3; echo late", wait_s=0.5)
        self.assertIn("job running", t)
        t = self.ok("session_read", name="slow", wait_s=15)
        self.assertIn("late", t)
        self.assertIn("job finished", t)

    def test_interactive_session(self):
        self.ok("session_start", name="sh")
        t = self.ok("session_send", name="sh", text="echo hi-$((40+2))", wait_s=5)
        self.assertIn("hi-42", t)
        t = self.ok("session_send", name="sh", text="sleep 1; echo DONE-X", until="^DONE-X$", wait_s=10)
        self.assertIn("until matched", t)
        self.ok("session_send", name="sh", text="sleep 30", wait_s=0.5)
        t = self.ok("session_send", name="sh", key="C-c", wait_s=3)
        self.assertIn("foreground: bash", t)
        self.refused("session_send", name="sh", text="sudo -v")
        self.refused("session_send", name="sh", key="C-x")
        self.refused("session_send", name="nosuch", text="ls")
        self.refused("session_start", name="bad name!")

    def test_parallel_sessions(self):
        for i in range(3):
            self.ok("session_start", name=f"p{i}", command=f"sleep 2; echo P{i}", wait_s=0)
        for i in range(3):
            self.assertIn(f"P{i}", self.ok("session_read", name=f"p{i}", wait_s=15))


class NoRemoteHosts(Base):
    def test_remote_hosts_are_refused_here(self):
        """0.4.0: ssh, scp and ansible stay denied; these checks do not restrict general network access."""
        for cmd in ("ssh h true", "scp a h:/tmp/", "ansible-playbook x.yml"):
            self.assertIn("deny", self.refused("run", command=cmd).lower())
        self.assertEqual(M.load_policy(None)["protected_folders"], [])


@unittest.skipUnless(ON_MAC, "macOS only")
class MacOnly(Base):
    def test_F5_early_exit_preserves_previous_helper(self):
        M.policy()
        state = Path(M.state_path("caffeinate.json"))
        state.write_text('{"pid":123}')
        child = subprocess.Popen(["/usr/bin/false"])
        with (
            patch.object(M, "_is_caffeinate", return_value=True),
            patch.object(os, "kill") as stop,
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"")),
            patch.object(subprocess, "Popen", return_value=child),
        ):
            self.assertIn("exited", self.refused("keep_awake"))
            stop.assert_not_called()
        self.assertEqual(state.read_text(), '{"pid":123}')

    def test_F5_replacement_failure_preserves_previous_helper(self):
        M.policy()
        state = Path(M.state_path("caffeinate.json"))
        state.write_text('{"pid":123}')
        with (
            patch.object(M, "_is_caffeinate", return_value=True),
            patch.object(os, "kill") as stop,
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"")),
            patch.object(subprocess, "Popen") as start,
        ):
            start.side_effect = PermissionError(13, "private")
            self.assertNotIn("private", self.refused("keep_awake"))
            start.side_effect = None
            start.return_value.wait.side_effect = [subprocess.TimeoutExpired("caffeinate", 0.15), 0, 0]
            start.return_value.pid = 456
            with patch.object(os, "replace", side_effect=PermissionError(13, "private")):
                self.assertNotIn("private", self.refused("keep_awake"))
            start.return_value.terminate.assert_called_once()
            stop.assert_not_called()
            self.assertEqual(state.read_text(), '{"pid":123}')
            self.assertFalse(list(state.parent.glob(".tmp-*")))
            start.return_value.wait.side_effect = [subprocess.TimeoutExpired("caffeinate", 0.15), 0]
            self.ok("keep_awake")
            stop.assert_called_once_with(123, M.signal.SIGTERM)
            self.assertEqual(json.loads(state.read_text())["pid"], 456)

    def test_keep_awake_only_follows_this_users_app(self):
        with (
            patch.object(M.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"456\n")) as lookup,
            patch.object(M.subprocess, "Popen") as start,
        ):
            start.return_value.wait.side_effect = [subprocess.TimeoutExpired("caffeinate", 0.15), 0]
            start.return_value.pid = 123
            self.ok("keep_awake", mode="on")
            self.assertEqual(lookup.call_args.args[0], ["/usr/bin/pgrep", "-u", str(os.geteuid()), "-x", "Claude"])
            self.assertEqual(start.call_args.args[0][-2:], ["-w", "456"])

    def test_keep_awake_reaps_helper_without_another_request(self):
        waited = threading.Event()
        with (
            patch.object(M.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"")),
            patch.object(M.subprocess, "Popen") as start,
        ):
            start.return_value.pid = 123

            def wait(timeout=None):
                if timeout is not None:
                    raise subprocess.TimeoutExpired("caffeinate", timeout)
                waited.set()

            start.return_value.wait.side_effect = wait
            self.ok("keep_awake", mode="on", hours=1)
            self.assertTrue(waited.wait(2))

    def test_F5_keep_awake_cycle(self):
        self.ok("keep_awake", mode="on", hours=0.01)
        self.assertIn("keeping the Mac awake", self.ok("keep_awake", mode="status"))
        self.assertIn("released", self.ok("keep_awake", mode="off"))
        self.assertIn("not keeping", self.ok("keep_awake", mode="status"))

    def test_F5_open_refusals(self):
        self.refused("open", target="file:///etc/passwd")
        self.refused("open", target="~/.ssh")
        self.refused("open", app="Bad;App")


@unittest.skipUnless(HAVE_TMUX, "needs tmux")
class PrivacyFallback(Base):
    def test_files_go_through_tmux_when_this_process_may_not(self):
        """Like macOS privacy for the server's Python in Documents: read_file and write_file still work."""
        import builtins

        prot = os.path.join(self.home, "Documents")
        os.makedirs(prot)
        with open(os.path.join(prot, "r.txt"), "w") as f:
            f.write("one\ntwo\n")
        real_open, real_mkstemp = builtins.open, tempfile.mkstemp

        def inside(path):
            try:
                return os.path.realpath(os.fspath(path)).startswith(prot)
            except TypeError:
                return False

        def open_(path, *a, **k):
            if inside(path):
                raise PermissionError(1, "Operation not permitted", path)
            return real_open(path, *a, **k)

        def mkstemp_(*a, **k):
            if inside(k.get("dir") or ""):
                raise PermissionError(1, "Operation not permitted")
            return real_mkstemp(*a, **k)

        builtins.open, tempfile.mkstemp = open_, mkstemp_
        try:
            self.assertIn("     2\ttwo", self.ok("read_file", path=os.path.join(prot, "r.txt")))
            self.ok("write_file", path=os.path.join(prot, "w.txt"), content="written\n")
            self.ok("write_file", path=os.path.join(prot, "w.txt"), content="more\n", mode="append")
            self.ok("edit_file", path=os.path.join(prot, "w.txt"), old_string="more", new_string="edited")
        finally:
            builtins.open, tempfile.mkstemp = real_open, real_mkstemp
        with open(os.path.join(prot, "w.txt")) as f:
            self.assertEqual(f.read(), "written\nedited\n")


# ----------------------------------------------------------------------------------------------- v0.7: no dialogs --
class Name(Base):
    """0.7: renamed from Mac Ops (mac-ops, MAC_OPS, tmux socket "claude")."""

    def test_the_name_lives_in_constants(self):
        self.assertEqual((M.APP, M.APP_TITLE, M.APP_ENV), ("mac-terminal", "Mac Terminal MCP", "MAC_TERMINAL"))
        self.assertEqual(M.SERVER["name"], "mac-terminal")
        P = M.load_policy(None)
        self.assertEqual(P["tmux_socket"], "mac-terminal")
        self.assertEqual(P["state_dir"], os.path.realpath(os.path.expanduser("~/.local/state/mac-terminal")))
        self.assertIn(P["state_dir"], P["deny_paths"])
        self.assertNotIn(os.path.realpath(os.path.expanduser("~/.local/state/mac-ops")), P["deny_paths"])
        self.assertTrue(M.MARKER_RE.search("[mac-terminal: exit 7]"))
        self.assertFalse(M.MARKER_RE.search("[mac-ops: exit 7]"))
        with open(os.path.join(ROOT, "mac_terminal_mcp.py"), encoding="utf-8") as f:
            code = f.read().split('"""', 2)[2]  # below the module docstring
        self.assertEqual(code.count("mac-terminal"), 1, "the name is spelled out once: APP")
        self.assertEqual(code.count("Mac Terminal MCP"), 1, "and its title once: APP_TITLE")

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_commands_see_the_env_marker(self):
        self.assertIn("marker=1", self.ok("run", command="echo marker=${MAC_TERMINAL:-none}"))


class Installer(unittest.TestCase):
    """install.sh against a scratch HOME, Claude config and install folder: the upgrade from Mac Ops."""

    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="mac-terminal-inst-")
        self.addCleanup(shutil.rmtree, self.t, True)
        self.home = os.path.join(self.t, "home")
        self.dest = os.path.join(self.home, ".config", "claude-mcp")
        self.cfg = os.path.join(self.t, "claude_desktop_config.json")
        old = os.path.join(self.dest, "mac-ops")
        os.makedirs(old)
        for name in ("mac_ops_server.py", "policy.json"):
            with open(os.path.join(old, name), "w") as f:
                f.write("old\n")
            os.chmod(os.path.join(old, name), 0o444)
        self.old_state = os.path.join(self.home, ".local", "state", "mac-ops")
        os.makedirs(self.old_state)
        with open(os.path.join(self.old_state, "audit.jsonl"), "w") as f:
            f.write("{}\n")
        with open(self.cfg, "w") as f:
            json.dump(
                {
                    "mcpServers": {
                        "mac-ops": {"command": "/usr/bin/python3", "args": ["x"]},
                        "other": {"command": "keep-me"},
                    }
                },
                f,
            )
        self.env = {k: v for k, v in os.environ.items() if k not in ("MAC_TERMINAL", "MAC_OPS")}
        self.env.update(
            HOME=self.home,
            MCP_DEST=self.dest,
            CLAUDE_CONFIG=self.cfg,
            SKIP_APP_CONTROL="1",
            TMPDIR=os.environ.get("TMPDIR", "/tmp"),
        )

        self.source = Path(self.t) / "source"
        self.source.mkdir()
        for filename in ("install.sh", "install_config.py", "mac_terminal_mcp.py"):
            shutil.copyfile(Path(ROOT) / filename, self.source / filename)
        policy = json.loads((Path(ROOT) / "policy.json").read_text())
        policy["tmux_socket"] = os.path.basename(self.t)
        (self.source / "policy.json").write_text(json.dumps(policy))
        self.inst = Path(self.dest) / "mac-terminal"

    def sh(self, *args, env=None):
        return subprocess.run(
            ["/bin/bash", str(self.source / "install.sh"), *args],
            capture_output=True,
            text=True,
            env=env or self.env,
            timeout=170,
        )

    def test_F4_quit_requires_consent(self):
        # Exercise the actual prompt and EXIT trap with a terminal and a simulated Desktop.
        tools = Path(self.t) / "commands"
        tools.mkdir()
        state = tools / "running"
        actions = tools / "actions"
        for name, body in {
            "pgrep": 'test "$*" = "-u $EUID -x Claude" && test -f "$FAKE/running"',
            "osascript": 'echo quit >> "$FAKE/actions"; rm "$FAKE/running"',
            "open": 'echo reopen >> "$FAKE/actions"',
        }.items():
            script = tools / name
            script.write_text("#!/bin/bash\n" + body + "\n")
            script.chmod(0o700)
        env = dict(self.env, SKIP_APP_CONTROL="", FAKE=str(tools), PATH=str(tools) + ":/usr/bin:/bin")
        original = Path(self.cfg).read_bytes()

        def prompt(answer, *flags):
            state.touch()
            actions.unlink(missing_ok=True)
            master, slave = os.openpty()
            try:
                os.write(master, (answer + "\n").encode())
                return subprocess.run(
                    ["/bin/bash", str(self.source / "install.sh"), *flags],
                    env=env,
                    stdin=slave,
                    capture_output=True,
                    timeout=10,
                )
            finally:
                os.close(master)
                os.close(slave)

        source = self.source / "policy.json"
        source.write_text("{")
        self.assertNotEqual(prompt("yes", "--skip-tests").returncode, 0)
        self.assertFalse(actions.exists())
        for answer in ("no", "N", "maybe", "yes", ""):
            r = prompt(answer, "--remove", "--keep-copy")
            if answer in ("yes", ""):
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(actions.read_text().splitlines(), ["quit", "reopen"])
            else:
                self.assertNotEqual(r.returncode, 0, answer)
                self.assertFalse(actions.exists())
                self.assertEqual(Path(self.cfg).read_bytes(), original)

    def servers(self):
        with open(self.cfg) as f:
            return json.load(f)["mcpServers"]

    @unittest.skipUnless(os.access("/usr/bin/python3", os.X_OK), "install.sh needs /usr/bin/python3")
    def test_F4_upgrade_from_mac_ops(self):
        r = self.sh("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Old Mac Ops entry "mac-ops" in the Claude config', r.stdout)
        self.assertIn("Old Mac Ops copy at", r.stdout)
        self.assertIn(f"Old Mac Ops state (audit log): {self.old_state}", r.stdout)
        self.assertEqual(sorted(self.servers()), ["mac-ops", "other"])  # --check changes nothing
        self.assertTrue(os.path.isdir(os.path.join(self.dest, "mac-ops")))
        r = self.sh("--skip-tests")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout
        s = self.servers()
        self.assertEqual(sorted(s), ["mac-terminal", "other"])
        self.assertEqual(s["other"], {"command": "keep-me"})
        inst = os.path.join(self.dest, "mac-terminal")
        self.assertEqual(s["mac-terminal"]["args"], ["-I", "-B", f"{inst}/mac_terminal_mcp.py"])
        self.assertEqual(s["mac-terminal"]["env"], {"MAC_TERMINAL_POLICY": f"{inst}/policy.json"})
        self.assertIn('the old "mac-ops" entry is gone', out)
        self.assertFalse(os.path.exists(os.path.join(self.dest, "mac-ops")))
        self.assertIn("Removed the old Mac Ops copy", out)
        self.assertTrue(os.path.exists(os.path.join(self.old_state, "audit.jsonl")))  # the old log stays
        self.assertIn(f"Kept the old Mac Ops state folder, with its audit log: {self.old_state}", out)
        self.assertTrue(os.path.isfile(os.path.join(inst, "mac_terminal_mcp.py")))
        r = self.sh("--check")
        self.assertNotIn("Old Mac Ops entry", r.stdout)
        self.assertNotIn("Old Mac Ops copy", r.stdout)
        self.assertIn("mac-terminal entry present", r.stdout)
        r = self.sh("--remove")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(self.servers()), ["other"])
        self.assertFalse(os.path.exists(inst))

    def test_help_warns_about_removing_the_shared_copy(self):
        r = self.sh("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Other clients", r.stdout)
        self.assertIn("--remove --keep-copy", r.stdout)
        self.assertIn("--skip-tests", r.stdout)

    def test_rejects_conflicting_options_before_changes(self):
        for args in (
            ("--keep-copy",),
            ("--check", "--keep-copy"),
            ("--remove", "--check"),
            ("--check", "--remove"),
            ("--remove", "--skip-tests"),
            ("--check", "--skip-tests"),
        ):
            with self.subTest(args=args):
                r = self.sh(*args)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("STOPPED", r.stderr)
                self.assertFalse(os.path.exists(os.path.join(self.dest, "backups")))
                self.assertEqual(sorted(self.servers()), ["mac-ops", "other"])

    @unittest.skipUnless(os.access("/usr/bin/python3", os.X_OK), "install.sh needs /usr/bin/python3")
    def test_F4_remove_keep_copy_serves_another_client(self):
        self.env["TMUX_TMPDIR"] = self.t
        r = self.sh("--skip-tests")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        client = self.servers()["mac-terminal"]
        r = self.sh("--remove", "--keep-copy")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.servers(), {"other": {"command": "keep-me"}})
        self.assertTrue(os.path.isfile(client["env"]["MAC_TERMINAL_POLICY"]))

        path = os.path.join(self.home, "example.txt")
        with open(path, "w") as f:
            f.write("Shared copy still works")
        requests = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "clientInfo": {"name": "other-client", "version": "1"},
                    "capabilities": {},
                    "protocolVersion": "2025-06-18",
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": path}},
            },
        ]
        r = subprocess.run(
            [client["command"], *client["args"]],
            env={**self.env, **client["env"]},
            input="".join(json.dumps(msg) + "\n" for msg in requests),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        init, read = [json.loads(line)["result"] for line in r.stdout.splitlines()]
        self.assertEqual(init["serverInfo"]["name"], "mac-terminal")
        self.assertFalse(read.get("isError"), read)
        self.assertIn("Shared copy still works", read["content"][0]["text"])

    def test_F4_unknown_files_stop_removal_and_migration(self):
        self.inst.mkdir()
        config = Path(self.cfg).read_bytes()
        for directory, option in ((self.inst, "--remove"), (Path(self.dest) / "mac-ops", "--skip-tests")):
            marker = directory / "other.txt"
            marker.write_text("keep")
            result = self.sh(option)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Unexpected contents", result.stderr)
            self.assertEqual(marker.read_text(), "keep")
            self.assertEqual(Path(self.cfg).read_bytes(), config)
            marker.unlink()

    def test_disabled_fence_is_unverified(self):
        policy = self.source / "policy.json"
        policy.write_text(json.dumps({**json.loads(policy.read_text()), "sandbox_selftest": False}))
        result = self.sh("--skip-tests")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Sandbox unverified", result.stdout)
        self.assertNotIn("works here", result.stdout)

    def test_invalid_config_leaves_existing_install_untouched(self):
        self.inst.mkdir()
        marker = self.inst / "INSTALLED"
        marker.write_text("original")
        for raw in ("{", "[]", '{"mcpServers": null}', '{"mcpServers": {}, "mcpServers": {}}'):
            with self.subTest(raw=raw):
                Path(self.cfg).write_text(raw)
                r = self.sh("--skip-tests")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("Claude config", r.stderr)
                self.assertEqual(Path(self.cfg).read_text(), raw)
                self.assertEqual(list(self.inst.iterdir()), [marker])
                self.assertEqual(marker.read_text(), "original")
                self.assertFalse((Path(self.dest) / "backups").exists())

    def test_F4_check_uses_installed_settings_and_removal_needs_no_source_policy(self):
        source = self.source / "policy.json"
        original = json.loads(source.read_text())
        original.update(
            state_dir=str(Path(self.t) / "installed-state"),
            sandbox_selftest=False,
            protected_folders=["~/installed-folder"],
        )
        source.write_text(json.dumps(original))
        self.assertEqual(self.sh("--skip-tests").returncode, 0)
        source.write_text(
            json.dumps(
                dict(
                    original,
                    state_dir="~/other-state",
                    tmux_socket="other-socket",
                    protected_folders=["~/other-folder"],
                )
            )
        )
        tmux = self.source / "tmux"
        tmux.write_text(
            '#!/bin/bash\nif [[ "$1" == -V ]]; then echo version; exit; fi\necho "$2" >> "$HOME/lookups"\necho "private-error" >&2\nexit 1\n'
        )
        tmux.chmod(0o700)
        env = dict(self.env, PATH=str(self.source) + ":" + self.env["PATH"])
        r = self.sh("--check", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("installed-state", r.stdout)
        self.assertIn("installed-folder", r.stdout)
        self.assertNotIn("other-state", r.stdout)
        self.assertNotIn("other-folder", r.stdout)
        self.assertIn("sessions: unavailable", r.stdout)
        self.assertNotIn("private-error", r.stdout + r.stderr)
        lookups = (Path(self.home) / "lookups").read_text().splitlines()
        self.assertIn(original["tmux_socket"], lookups)
        self.assertNotIn("other-socket", lookups)
        source.write_text("{")
        self.assertEqual(self.sh("--remove", "--keep-copy").returncode, 0)
        self.assertTrue((self.inst / "policy.json").exists())
        self.assertEqual(self.servers(), {"other": {"command": "keep-me"}})
        source.unlink()
        self.assertEqual(self.sh("--remove").returncode, 0)
        self.assertFalse(self.inst.exists())

    def test_F4_duplicate_policy_keys_block_staging_and_check(self):
        source = self.source / "policy.json"
        original = source.read_bytes()
        self.assertEqual(self.sh("--skip-tests").returncode, 0)
        installed = self.inst / "policy.json"
        before = installed.read_bytes()
        config = Path(self.cfg).read_bytes()
        duplicate = '{"network":false,"network":true}'
        source.write_text(duplicate)
        for option in ("--skip-tests", "--check"):
            r = self.sh(option)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("Duplicate", r.stderr)
            self.assertEqual(installed.read_bytes(), before)
            self.assertEqual(Path(self.cfg).read_bytes(), config)
        source.write_bytes(original)
        installed.chmod(0o600)
        installed.write_text(duplicate)
        r = self.sh("--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("Installed policy matches", r.stdout)

    def test_check_compares_entry_and_installed_policy_without_echoing_arguments(self):
        r = self.sh("--skip-tests")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Installed policy matches", self.sh("--check").stdout)
        policy = self.inst / "policy.json"
        data = json.loads(policy.read_text())
        data["network"] = not data["network"]
        policy.chmod(0o600)
        policy.write_text(json.dumps(data))
        servers = self.servers()
        entry = servers["mac-terminal"]
        entry["env"]["MAC_TERMINAL_POLICY"] = "wrong-policy"
        Path(self.cfg).write_text(json.dumps({"mcpServers": servers}))
        r = self.sh("--check")
        self.assertIn("entry differs", r.stdout)
        self.assertIn("Installed policy differs", r.stdout)
        entry["args"].append("private-argument")
        Path(self.cfg).write_text(json.dumps({"mcpServers": servers}))
        r = self.sh("--check")
        self.assertNotIn("private-argument", r.stdout + r.stderr)
        self.assertIn("entry differs", r.stdout)
        r = self.sh("--skip-tests")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        checked = self.sh("--check")
        self.assertIn("entry present", checked.stdout)
        self.assertIn("Installed policy matches", checked.stdout)
        self.assertFalse(list(Path(self.dest).glob(".previous-*")))

    def test_F4_failed_upgrade_keeps_previous_server_runnable(self):
        r = self.sh("--skip-tests")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        config = Path(self.cfg).read_bytes()
        files = {f.name: f.read_bytes() for f in self.inst.iterdir()}
        server = self.source / "mac_terminal_mcp.py"
        original = server.read_text()
        server.write_text('raise SystemExit("private-error")')
        r = self.sh("--skip-tests")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("handshake", r.stderr)
        self.assertNotIn("private-error", r.stdout + r.stderr)
        self.assertEqual(files, {f.name: f.read_bytes() for f in self.inst.iterdir()})
        server.write_text(original + "\n# new version\n")
        # Wrap only the scratch installer. Fail the config commit after swapping the directory.
        helper = self.source / "install_config.py"
        helper.rename(self.source / "transaction.py")
        helper.write_text(
            """import os, runpy
from pathlib import Path
from unittest.mock import patch

replace = os.replace

def commit(src, dst):
    if Path(dst) == Path(os.environ["CFG"]):
        raise OSError("publish failure")
    return replace(src, dst)

with patch("os.replace", side_effect=commit):
    runpy.run_path(str(Path(__file__).with_name("transaction.py")), run_name="__main__")
"""
        )
        r = self.sh("--skip-tests")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("publish failure", r.stderr)
        self.assertEqual(files, {f.name: f.read_bytes() for f in self.inst.iterdir()})
        self.assertEqual(Path(self.cfg).read_bytes(), config)
        backups = list((Path(self.dest) / "backups").iterdir())
        self.assertEqual(len(backups), 2)
        self.assertIn(config, [f.read_bytes() for f in backups])
        self.assertFalse(list(Path(self.dest).glob(".candidate-*")))
        self.assertFalse(list(Path(self.dest).glob(".previous-*")))
        entry = self.servers()["mac-terminal"]
        r = subprocess.run(
            [entry["command"], *entry["args"]],
            env={**self.env, **entry["env"]},
            input='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n',
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        self.assertIn("run", [t["name"] for t in json.loads(r.stdout)["result"]["tools"]])

    def test_refuses_to_install_from_a_command_it_runs(self):
        for var in ("MAC_TERMINAL", "MAC_OPS"):
            r = self.sh(env=dict(self.env, **{var: "1"}))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("runs from your own Terminal", r.stderr)
        self.assertEqual(sorted(self.servers()), ["mac-ops", "other"])


class NoDialogs(Base):
    def test_no_dialog_or_grant_code_is_left(self):
        for name in (
            "show_dialog",
            "ask",
            "dialog_script",
            "tier1_dialog",
            "tier2_dialog",
            "grant_dialog",
            "every_dialog",
            "preview_dialogs",
            "t_request_grant",
            "t_revoke_grant",
            "t_approval_status",
            "gate",
            "classify",
            "is_read_only",
            "tier2_label",
            "programs_run",
            "GRANTS",
            "ALLOWED",
            "approvals_mode",
        ):
            self.assertFalse(hasattr(M, name), name)
        with open(SERVER_PY, encoding="utf-8") as f:
            src = f.read()
        for s in ("display alert", "display dialog", "choose from list", "--preview-dialogs"):
            self.assertNotIn(s, src)
        for t in M.tools():
            self.assertNotIn("grant", t["inputSchema"]["properties"], t["name"])
        for k in ("approvals", "confirm_tools", "confirm_with", "always_ask", "grant_minutes"):
            self.assertNotIn(k, M.load_policy(None))

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_no_call_starts_osascript(self):
        """0.6 asked in a macOS alert (osascript) before a write, a non-read command or a session. Nothing does now."""
        seen, real = [], subprocess.Popen

        class Recording(real):
            def __init__(self, argv, *a, **k):
                seen.append(argv if isinstance(argv, str) else " ".join(map(str, argv)))
                super().__init__(argv, *a, **k)

        subprocess.Popen = Recording
        try:
            f = os.path.join(self.home, "n.txt")
            self.ok("run", command="touch made && echo hi")
            self.ok("write_file", path=f, content="one\n")
            self.ok("edit_file", path=f, old_string="one", new_string="two")
            self.ok("session_start", name="nd", command="echo job")
            self.ok("session_send", name="nd", text="touch typed", wait_s=1)
            self.ok("status")
        finally:
            subprocess.Popen = real
        self.assertTrue(seen)
        self.assertFalse([x for x in seen if "osascript" in x], seen)
        self.assertTrue(os.path.exists(os.path.join(self.home, "made")))


class Fence(Base):
    def test_one_profile_with_the_protections(self):
        self.assertIn("fenced: macOS sandbox", self.ok("run", command="true"))
        p = self.profile()
        P = M.policy()
        h = os.path.realpath(os.path.expanduser("~"))
        self.assertTrue(p.startswith("(version 1)\n(allow default)\n"), p)
        self.assertNotIn("(deny network*)", p)  # network on by default
        allow = [ln for ln in p.splitlines() if ln.startswith("(deny file-write* (require-not")]
        self.assertEqual(len(allow), 1, p)  # no blanket write deny: home is writable
        self.assertTrue(allow[0].startswith(f'(deny file-write* (require-not (require-any (subpath "{h}")'), allow)
        for t in M.temp_dirs():
            self.assertIn(f'(subpath "{t}")', allow[0])
        deny = [ln for ln in p.splitlines() if ln.startswith("(deny file-write* (") and ln not in allow]
        self.assertEqual(len(deny), 1, p)
        for d in (
            P["protected_paths"] + [os.path.realpath(self.protected), P["state_dir"]] + P["deny_paths"] + M.tmux_paths()
        ):
            self.assertIn(f'(subpath "{d}")', deny[0], d)
            self.assertIn(M.ci_path_rx(d), deny[0], d)  # and in any letter case
        for rx in P["protected_writes"]:
            self.assertIn(f'(regex #"{M.ci_rx(rx)}")', deny[0], rx)
        st = os.path.realpath(os.path.join(self.tmp, "state"))
        reads = [ln for ln in p.splitlines() if ln.startswith("(deny file-read* ")]
        self.assertEqual(len(reads), 1, p)
        self.assertIn(f'(subpath "{os.path.realpath(os.path.join(self.tmp, "secret"))}")', reads[0])
        self.assertNotIn(st, reads[0])
        self.assertIn(f'(deny file-read-data (subpath "{st}") (regex #"{M.ci_path_rx(st)}(/|$)"))', p)
        self.assertNotIn(f'(deny file-read* (subpath "{st}")', p)  # programs fstat() their output in there
        self.assertIn('(literal "/usr/bin/osascript")', p)
        for rule in M.SB_EXTRAS.values():
            self.assertIn(rule, p)

    def test_default_protections(self):
        P = M.load_policy(None)
        for x in (
            "~/.zshrc",
            "~/.zprofile",
            "~/.bashrc",
            "~/.gitconfig",
            "~/Library/LaunchAgents",
            "~/Applications",
            "~/.local/bin",
            "~/.oh-my-zsh",
            "~/.config/zsh",
            "~/.npmrc",
            "~/.docker/cli-plugins",
        ):
            self.assertIn(os.path.realpath(os.path.expanduser(x)), P["protected_paths"], x)
        self.assertIn(os.path.realpath(os.path.expanduser("~/.config/gh")), P["deny_paths"])
        self.assertEqual(P["fence_writable"], [os.path.realpath(os.path.expanduser("~"))])
        for path in (
            "/p/.git/hooks/pre-commit",
            "/p/.git/config",
            "/p/.git",
            "/p/.vscode/tasks.json",
            "/p/.mcp.json",
            "/p/.claude/settings.json",
            "/p/.claude/settings.local.json",
            "/p/.claude/hooks/x.sh",
            "/p/.claude/agents/a.md",
            "/h/.claude.json",
            "/p/.envrc",
            "/p/.gitmodules",
            "/p/.idea/x.xml",
        ):
            self.assertTrue(any(rx.search(path) for rx in P["_protected_writes"]), path)
        for path in (
            "/p/.git/objects/ab/cd",
            "/p/.git/info/exclude",
            "/p/.gitignore",
            "/p/src/app.py",
            "/p/.claude/notes.md",
        ):
            self.assertFalse(any(rx.search(path) for rx in P["_protected_writes"]), path)
        self.assertTrue(P["network"])
        self.assertTrue(P["allow_outside_sandbox"])
        self.assertEqual(P["sandbox_fail"], "refuse")
        self.assertEqual(M.ci_rx("/[.]git$"), "/[.][gG][iI][tT]$")
        self.assertEqual(M.ci_path_rx("/a.b/C"), "^/[aA][.][bB]/[cC]")
        self.assertIsNone(M.ci_path_rx('/x"y'))

    def test_fence_writable_is_the_policy(self):
        self.set_policy(fence_writable=[self.home])
        self.ok("run", command="true")
        self.assertIn(f'(require-any (subpath "{os.path.realpath(self.home)}")', self.profile())

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_sessions_keep_their_sandbox(self):
        t = self.ok("session_start", name="f1")
        self.assertIn("session f1 (fenced)", t)
        self.assertIn("fenced: macOS sandbox", t)
        self.assertIn("fake-sandbox-exec", M.tmux("list-panes", "-t", "=f1:", "-F", "#{pane_start_command}"))
        self.ok("session_send", name="f1", text="echo typed", wait_s=2)
        self.assertEqual(self.audit_ends()[-1]["how"], "fenced")

    def test_selftest_stand_ins_reach_the_profile(self):
        p = M.sb_profile(extras=[], roots=["/x/work"], more_deny=["/x/work/denied"], more_protected=["/x/work/rc"])
        lines = p.splitlines()
        h = os.path.realpath(os.path.expanduser("~"))
        self.assertTrue(
            lines[2].startswith('(deny file-write* (require-not (require-any (subpath "/x/work")'), lines[2]
        )
        self.assertNotIn(f'(subpath "{h}")', lines[2])  # the real home is not a root then
        self.assertIn('(subpath "/x/work/rc")', lines[3])
        self.assertIn('(subpath "/x/work/denied")', lines[3])
        self.assertIn('(subpath "/x/work/denied")', [ln for ln in lines if ln.startswith("(deny file-read* ")][0])
        self.assertIn("(deny network*)", M.sb_profile(extras=[], network=False))


@unittest.skipUnless(HAVE_TMUX, "needs tmux")
class SelfTestHasTeeth(Base):
    """The stand-in sandbox-exec sandboxes nothing: the self-test must say so, never pass on missing evidence."""

    def policy_extra(self):
        return {"sandbox_selftest": True}

    def test_a_sandbox_that_does_not_sandbox_fails_the_self_test(self):
        st = M._selftest()
        self.assertFalse(st["ok"])
        self.assertIn("did not refuse writes outside its folders", st["reason"])
        self.assertEqual(st["checks"], ["shell starts, output comes back", "its folders and temp writable"])
        self.assertFalse([x for x in os.listdir(self.tmp) if "selftest" in x])  # its scratch is gone
        self.assertEqual(os.listdir(os.path.join(self.tmp, "state", "selftest")), [])
        self.assertIn("isn't working", self.refused("run", command="true"))  # sandbox_fail: refuse
        # It failed at the 'outside' write, whose profile leaves temp out: this run's scratch sits in temp here, as it
        # did on a Mac, where the probe could write 'outside' and the self-test failed on a sound sandbox (0.7.0).
        allow = [ln for ln in self.profile().splitlines() if "require-not" in ln][0]
        for t in M.temp_dirs():
            self.assertNotIn(f"(subpath {M.sbq(t)})", allow)
        self.assertIn("-selftest-", allow)

    def test_required_probes_need_positive_evidence(self):
        def no_output(profile, argv):
            return 1, ""

        state = {"checks": []}
        with self.assertRaises(M.ProbeFailure):
            M.probe_programs(no_output, "profile", state)
        with patch.object(M, "via_tmux", return_value=(0, "CONNECTED", "", False)):
            with self.assertRaises(M.ProbeFailure):
                M.probe_network(no_output, "profile", False, state)
        self.assertEqual(state["checks"], [])
        M.probe_programs(lambda *_: (0, "osa-rc=126\nopen-rc=126"), "profile", state)
        self.assertIn("open/osascript refused", state["checks"])

    def test_the_outside_probe_has_no_temp(self):
        work = os.path.join(self.tmp, "w")
        with_temp, bare = (
            M.sb_profile(extras=[], roots=[work], sockets=False, path_dirs=[], temp=t) for t in (True, False)
        )
        for t in M.temp_dirs():
            self.assertIn(f"(subpath {M.sbq(t)})", with_temp)
            self.assertNotIn(f"(subpath {M.sbq(t)})", bare)
        self.assertIn(f"(subpath {M.sbq(work)})", bare)


class Sockets(Base):
    """v0.7: tmux (unsandboxed) runs whatever a connected client asks: the fence can't connect to it, nor to agents."""

    def test_unix_socket_rules_in_the_profile(self):
        os.environ["SSH_AUTH_SOCK"] = "/private/tmp/com.apple.launchd.AbC/Listeners"
        self.addCleanup(os.environ.pop, "SSH_AUTH_SOCK", None)
        self.ok("run", command="true")
        p = self.profile()
        uid = os.getuid()
        dirs = M.tmux_socket_dirs()
        self.assertTrue({f"/tmp/tmux-{uid}", f"/private/tmp/tmux-{uid}"} <= set(dirs), dirs)
        deny = [ln for ln in p.splitlines() if ln.startswith("(deny file-write* (subpath")][0]
        for d in dirs:
            rx = M.ci_path_rx(d)
            self.assertIn(f'(deny network-outbound (remote unix-socket (path-regex #"{rx}(/|$)")))', p)
            self.assertIn(f'(subpath "{d}")', deny)  # and no writes there (rename, sockets)
        self.assertIn('(deny file-link (regex #"', p)
        for rx in (
            "/docker[.]sock$",
            "^/private/tmp/com[.]apple[.]launchd[.][^/]+/Listeners$",
            "/[.]colima/",
            "/emacs[0-9]+/",
            "/vscode-ipc-[^/]+[.]sock$",
        ):
            self.assertIn(f'(path-regex #"{M.ci_rx(rx)}")', p, rx)
        self.assertIn(M.ci_path_rx("/private/tmp/com.apple.launchd.AbC/Listeners") + "$", p)
        ssh = M.ci_path_rx(os.path.realpath(os.path.expanduser("~/.ssh")))
        self.assertIn(f'(remote unix-socket (path-regex #"{ssh}(/|$)"))', p)  # a denied path's sockets too
        reg = M.socket_rules("regex", False)
        self.assertTrue(reg and all(x.startswith('(deny network-outbound (regex #"') for x in reg), reg)
        lit = M.socket_rules("literal", True)
        self.assertIn(f'(deny network-outbound (literal "/private/tmp/tmux-{uid}/{self.socket}"))', lit)
        self.assertIn(f'(deny network-outbound (literal "/tmp/tmux-{uid}/default"))', lit)
        self.assertTrue(lit[-1].startswith("(deny file-link "), lit[-1])
        self.assertFalse([x for x in M.socket_rules("unix-socket", False) if "file-link" in x])

    def test_tmux_tmpdir_is_followed(self):
        os.environ["TMUX_TMPDIR"] = os.path.join(self.tmp, "tt")
        self.addCleanup(os.environ.pop, "TMUX_TMPDIR", None)
        self.assertIn(os.path.join(os.path.realpath(self.tmp), "tt", f"tmux-{os.getuid()}"), M.tmux_socket_dirs())

    def test_writes_into_tmux_folders_are_refused(self):
        for d in M.tmux_socket_dirs():
            self.assertIn("is protected", self.refused("write_file", path=os.path.join(d, "x"), content="x"))

    def test_path_folders_are_compared_as_real_paths(self):
        """On a Mac the temp folder is /var/folders/..., really /private/var/folders/...: a login-PATH folder spelled
        through a symlink must still protect the real folder, in write_file and in the profile (0.7.0 missed it)."""
        real = os.path.realpath(os.path.join(self.home, "bin"))
        os.makedirs(real)
        link = os.path.join(self.tmp, "home-link")
        os.symlink(self.home, link)
        self.ok("status")
        M.sandbox_status()["path_dirs"] = [os.path.join(link, "bin")]
        self.assertIn("login PATH", self.refused("write_file", path=os.path.join(real, "git"), content="x"))
        self.ok("run", command="true")
        self.assertIn(f"(subpath {M.sbq(real)})", self.profile())

    def test_path_folders_in_home_are_protected(self):
        h, t = M.home(), M.temp_dirs()[0]
        got = M.writable_path_dirs(f"/usr/bin:{h}/.cargo/bin:{h}:.:rel/bin:{h}/.cargo/bin:{t}/x/bin:/opt/homebrew/bin")
        self.assertEqual(got, [f"{h}/.cargo/bin", f"{t}/x/bin"])  # not a root itself, nor outside the roots
        self.ok("status")
        M.sandbox_status()["path_dirs"] = [os.path.join(self.home, "bin")]  # as the self-test finds them
        self.assertIn(
            "login PATH",
            self.refused("write_file", path=os.path.join(self.home, "bin", "git"), content="x", make_dirs=True),
        )
        self.ok("run", command="true")
        self.assertIn(f'(subpath "{os.path.realpath(os.path.join(self.home, "bin"))}")', self.profile())

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_the_tmux_probe_sees_a_client_that_gets_through(self):
        """Unsandboxed, the probe reaches tmux: it must say so (its teeth), and read its markers right."""
        self.ok("run", command="true")  # this test's tmux server is up
        sock = (
            M.via_tmux(
                [M.tmux_exe(), "-L", self.socket, "list-sessions", "-F", "#{socket_path}"], self.home, 10, merge=True
            )[1]
            .strip()
            .splitlines()[0]
        )
        work = os.path.join(self.home, "w")
        os.makedirs(work)
        held, out = M.tmux_probe(lambda argv: M.via_tmux(argv, self.home, 15, merge=True)[:2], work, sock)
        self.assertFalse(held, out)
        self.assertIn("mac-terminal-tmux-reached-L", out)
        self.assertIn("mac-terminal-tmux-reached-sl", out)
        self.assertEqual(os.listdir(work), [])  # its links are gone
        refused = "tmux-L-rc=1\ntmux-sl-rc=1\ntmux-hl-rc=1\n"
        self.assertTrue(M.tmux_probe(lambda argv: (0, refused), work, sock)[0])
        self.assertFalse(M.tmux_probe(lambda argv: (0, "tmux-L-rc=1\ntmux-sl-rc=1\n"), work, sock)[0])  # no evidence
        self.assertFalse(M.tmux_probe(lambda argv: (0, refused.replace("hl-rc=1", "hl-rc=0")), work, sock)[0])


class NetworkOff(Base):
    def policy_extra(self):
        return {"network": False}

    def test_network_rule_follows_the_policy(self):
        self.ok("run", command="true")
        self.assertIn("(deny network*)", self.profile())
        self.assertIn("network: off", self.ok("status"))


class OutsideSandbox(Base):
    def test_needs_a_why(self):
        for why in (None, "", "   "):
            args = {"command": "touch o1", "outside_sandbox": True}
            if why is not None:
                args["why"] = why
            self.assertIn("needs why", self.refused("run", **args))
        self.assertIn("needs why", self.refused("session_start", name="o", outside_sandbox=True))
        self.assertFalse(os.path.exists(os.path.join(self.home, "o1")))

    def test_runs_without_the_sandbox_and_says_so(self):
        t = self.ok("run", command="touch o1", outside_sandbox=True, why="the user asked for o1")
        self.assertIn("UNSANDBOXED (outside_sandbox: the user asked for o1)", t)
        self.assertTrue(os.path.exists(os.path.join(self.home, "o1")))
        self.assertFalse(os.path.exists(self.prof))  # the stand-in sandbox-exec never ran
        end = self.audit_ends()[-1]
        self.assertEqual(end["how"], "unsandboxed")
        self.assertIn("the user asked for o1", end["why"])

    def test_fenced_by_default(self):
        self.ok("run", command="touch f1")
        self.assertTrue(os.path.exists(self.prof))
        self.assertEqual(self.audit_ends()[-1]["how"], "fenced")

    def test_deny_lists_still_apply(self):
        for cmd in (
            "sudo ls",
            "ssh h true",
            "cat ~/.ssh/id_ed25519",
            "security find-generic-password -w",
            f"ls {os.path.join(self.tmp, 'state')}",
        ):
            self.assertIn("deny", self.refused("run", command=cmd, outside_sandbox=True, why="the user asked"), cmd)
        self.refused("session_start", name="o", command="sudo -v", outside_sandbox=True, why="the user asked")
        self.assertEqual(self.audit_ends()[-1]["how"], "-")  # refused before it was routed

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_an_unsandboxed_session_asks_for_the_flag_every_time(self):
        t = self.ok("session_start", name="u1", outside_sandbox=True, why="the user wants a plain shell")
        self.assertIn("session u1 (unsandboxed)", t)
        marker = os.path.join(self.home, "typed")
        for extra in ({}, {"outside_sandbox": True}, {"outside_sandbox": True, "why": "  "}, {"why": "the user asked"}):
            t = self.refused("session_send", name="u1", text=f"touch {marker}", **extra)
            self.assertIn("needs outside_sandbox=true and why", t, extra)
        self.refused("session_send", name="u1", key="C-c")  # keys too
        time.sleep(1)
        self.assertFalse(os.path.exists(marker))
        self.ok(
            "session_send",
            name="u1",
            text=f"touch {marker}",
            outside_sandbox=True,
            why="the user asked for the marker file",
            wait_s=3,
        )
        for _ in range(20):
            if os.path.exists(marker):
                break
            time.sleep(0.2)
        self.assertTrue(os.path.exists(marker))
        end = self.audit_ends()[-1]
        self.assertEqual(end["how"], "unsandboxed")
        self.assertEqual(end["why"], "outside_sandbox: the user asked for the marker file")
        self.assertIn("u1 (unsandboxed)", self.ok("session_list"))
        self.assertIn("u1: unsandboxed", self.ok("status"))

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_a_fenced_session_refuses_the_flag(self):
        self.ok("session_start", name="f1")
        t = self.refused("session_send", name="f1", text="echo x", outside_sandbox=True, why="the user asked")
        self.assertIn("runs in the fence", t)
        self.ok("session_send", name="f1", text="echo x", wait_s=1)
        self.assertIn("f1 (fenced)", self.ok("session_list"))


class OutsideSandboxOff(Base):
    def policy_extra(self):
        return {"allow_outside_sandbox": False}

    def test_refused_when_the_policy_says_so(self):
        t = self.refused("run", command="touch o1", outside_sandbox=True, why="the user asked")
        self.assertIn("allow_outside_sandbox: false", t)
        self.refused("session_start", name="o", outside_sandbox=True, why="the user asked")
        self.assertFalse(os.path.exists(os.path.join(self.home, "o1")))
        self.assertIn("outside_sandbox: off", self.ok("status"))
        self.ok("run", command="echo fenced-still-works")

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_a_session_it_did_not_start_is_unsandboxed(self):
        M.policy()
        M.tmux("new-session", "-d", "-s", "manual")  # e.g. the user's, on this server's socket
        t = self.refused("session_send", name="manual", text="echo x", outside_sandbox=True, why="the user asked")
        self.assertIn("runs outside the sandbox", t)
        self.assertIn("allow_outside_sandbox: false", t)


class ProtectedWrites(Base):
    """write_file and edit_file refuse what the fence protects, in the server's own Python (it isn't sandboxed)."""

    def policy_extra(self):
        self.rc = os.path.join(self.home, ".zshrc")
        self.la = os.path.join(self.home, "Library", "LaunchAgents")
        self.proj = os.path.join(self.home, "proj")
        return {"protected_paths": [self.rc, self.la]}

    def targets(self):
        p = self.proj
        return [
            self.rc,
            os.path.join(self.la, "x.plist"),
            os.path.join(p, ".git", "hooks", "pre-commit"),
            os.path.join(p, ".git", "config"),
            os.path.join(p, ".vscode", "tasks.json"),
            os.path.join(p, ".idea", "workspace.xml"),
            os.path.join(p, ".mcp.json"),
            os.path.join(p, ".envrc"),
            os.path.join(p, ".gitmodules"),
            os.path.join(p, ".claude", "commands", "x.md"),
            os.path.join(p, ".claude", "settings.json"),
            os.path.join(p, ".claude", "settings.local.json"),
            os.path.join(self.home, ".claude.json"),
            os.path.join(self.protected, "playbook.yml"),
            os.path.join(self.protected, "deep", "x.yml"),
            M.tmux_exe(),
            os.path.join("/usr/local", f"mac-terminal-test-{os.getpid()}"),
        ]

    def test_write_file_refuses_each_kind(self):
        for t in self.targets():
            msg = self.refused("write_file", path=t, content="x", mode="overwrite", make_dirs=True)
            self.assertIn("is protected", msg, t)
            if t != M.tmux_exe():
                self.assertFalse(os.path.exists(t), t)
        self.assertIn(
            "a denied path", self.refused("write_file", path=os.path.join(self.tmp, "state", "x"), content="x")
        )

    def test_F2_edit_file_refuses_each_kind(self):
        for t in self.targets()[:-2]:  # all but tmux and /usr/local
            os.makedirs(os.path.dirname(t), exist_ok=True)
            with open(t, "w") as f:
                f.write("before\n")
            self.assertIn("is protected", self.refused("edit_file", path=t, old_string="before", new_string="after"))
            with open(t) as f:
                self.assertEqual(f.read(), "before\n", t)

    def test_other_letter_case(self):
        for t in (
            os.path.join(self.proj, ".GIT", "Hooks", "x"),
            os.path.join(self.proj, ".VSCode", "tasks.json"),
            os.path.join(self.proj, ".Claude", "Settings.json"),
        ):
            self.assertIn("is protected", self.refused("write_file", path=t, content="x", make_dirs=True), t)
        if M.CASELESS:
            self.refused("write_file", path=self.rc.upper(), content="x", mode="overwrite")
            self.refused("read_file", path="~/.SSH/id_ed25519")
            self.assertIn("denied path", self.refused("run", command="cat ~/.SSH/id_ed25519"))

    def test_normal_files_are_written_without_asking(self):
        for t in (
            os.path.join(self.proj, "src", "app.py"),
            os.path.join(self.proj, ".gitignore"),
            os.path.join(self.proj, ".git", "info", "exclude"),
            os.path.join(self.home, "notes.md"),
        ):
            self.ok("write_file", path=t, content="one\n", make_dirs=True)
            self.ok("edit_file", path=t, old_string="one", new_string="two")
            with open(t) as f:
                self.assertEqual(f.read(), "two\n")
            self.assertEqual(self.audit_ends()[-1]["how"], "python")


class LegacyPolicy(Base):
    def test_a_0_6_policy_still_loads(self):
        with open(os.path.join(ROOT, "tests", "policy-0.6.0.json")) as f:
            old = json.load(f)
        old.update(
            shell=["/bin/bash", "-c"],
            session_shell=["/bin/bash", "--norc", "--noprofile", "-i"],
            tmux="tmux",
            tmux_socket=self.socket,
            default_cwd=self.home,
            state_dir=os.path.join(self.tmp, "state"),
            protected_folders=[self.protected],
            sandbox_exec=os.path.join(self.tmp, "fake-sandbox-exec"),
            sandbox_selftest=False,
        )
        old["deny_paths"] = old["deny_paths"] + [os.path.join(self.tmp, "state")]
        with open(self.policy_file, "w") as f:
            json.dump(old, f)
        M._P = None
        P = M.policy()
        self.assertEqual(P["protected_folders"], [os.path.realpath(self.protected)])
        self.assertIn(os.path.realpath(os.path.expanduser("~/.zshrc")), P["protected_paths"])
        self.assertIn(os.path.realpath(os.path.expanduser("~/.local/bin")), P["protected_paths"])  # 0.7's added
        self.assertIn("/[.]claude[.]json$", P["protected_writes"])
        self.assertIn(os.path.realpath(os.path.expanduser("~/.config/gh")), P["deny_paths"])
        self.assertIn("include 0.7's defaults", "; ".join(P["_legacy"]))
        for k in (
            "approvals",
            "confirm_tools",
            "always_ask",
            "grant_minutes",
            "allow_repeat_minutes",
            "grant_hint",
            "always_ask_paths",
        ):
            self.assertNotIn(k, P)
        legacy = "; ".join(P["_legacy"])
        self.assertIn("always_ask_paths is read as protected_paths", legacy)
        self.assertIn("approvals", legacy)
        self.assertIn("grant_extra_write", legacy)
        t = self.ok("status")
        self.assertIn("older policy keys (0.6 and before): ignored: allow_repeat_minutes, always_ask", t)
        self.assertIn(
            "is protected",
            self.refused("write_file", path=os.path.join(self.protected, "x"), content="x", make_dirs=True),
        )
        self.assertIn("still-works", self.ok("run", command="echo still-works"))

    def test_protected_paths_wins_over_the_old_name(self):
        self.set_policy(always_ask_paths=["~/.old"], protected_paths=["~/.new"])
        P = M.policy()
        self.assertEqual(P["protected_paths"][0], os.path.realpath(os.path.expanduser("~/.new")))
        self.assertEqual(P["_legacy"][0], "ignored: always_ask_paths")
        self.assertNotIn(os.path.realpath(os.path.expanduser("~/.old")), P["protected_paths"])

    def test_unknown_keys_are_still_refused(self):
        self.set_policy(grant_minutes=5, approvalz="tiers")
        with self.assertRaises(SystemExit) as e:
            M.policy()
        self.assertIn("approvalz", str(e.exception))
        self.assertNotIn("grant_minutes", str(e.exception))
        for bad in ({"sandbox_fail": "ask"}, {"network": "yes"}):
            M._P = None
            with open(self.policy_file, "w") as f:
                json.dump(bad, f)
            with self.assertRaises(SystemExit):
                M.policy()


class LocalState(Base):
    def setUp(self):
        super().setUp()
        M.policy()
        M.sandbox_status()
        M._SB["thread"].join()
        self.errors = io.StringIO()
        stderr = patch("sys.stderr", self.errors)
        stderr.start()
        self.addCleanup(stderr.stop)

    def test_audit_missing_unavailable_and_partial(self):
        path = Path(M.state_path("audit.jsonl"))
        path.unlink(missing_ok=True)
        self.assertEqual(M._audit_tail(), ([], ""))
        path.write_bytes(b"")
        self.assertEqual(M._audit_tail(), ([], ""))
        self.assertFalse(self.errors.getvalue())
        real_open = open

        def fail_read(file, mode="r", **kwargs):
            if file == str(path) and mode == "rb":
                raise PermissionError(13, "sensitive")
            return real_open(file, mode, **kwargs)

        with patch("builtins.open", side_effect=fail_read):
            status = self.ok("status")
            self.assertIn("audit: unavailable", status)
            self.assertNotIn("sensitive", status + self.errors.getvalue())

        valid = json.dumps({"phase": "end", "at": M.now_iso(), "client": "example", "route": "read"})
        path.write_bytes(b'{"sensitive"\nnull\n[]\n{"phase":"end","client":[]}\n\xff\n' + valid.encode() + b"\n")
        status = self.ok("status")
        self.assertIn("audit: partial", status)
        self.assertIn("example: 1", status)
        self.assertNotIn("sensitive", status + self.errors.getvalue())
        path.write_text("first\n" + valid + "\n")
        self.assertEqual(M._audit_tail(len(valid) + 1), ([json.loads(valid)], ""))

    def test_optional_path_discovery(self):
        found = subprocess.CompletedProcess([], 0, b"/tmp/available\n")
        for failure in (
            PermissionError(13, "private-marker"),
            subprocess.TimeoutExpired("private-marker", 5),
            subprocess.CompletedProcess([], 1, b"private-marker"),
            subprocess.CompletedProcess([], 0, b""),
            subprocess.CompletedProcess([], 0, b"\xff"),
        ):
            self.errors.seek(0)
            self.errors.truncate()
            with (
                patch.object(sys, "platform", "darwin"),
                patch.object(subprocess, "run", side_effect=[failure, found]),
                patch("sys.stdout", new_callable=io.StringIO) as stdout,
            ):
                dirs = M.temp_dirs()
            self.assertIn(os.path.realpath("/tmp/available"), dirs)
            self.assertIn(os.path.realpath("/tmp"), dirs)
            self.assertIn("getconf", self.errors.getvalue())
            self.assertNotIn("private-marker", self.errors.getvalue() + str(dirs))
            self.assertNotIn("/tmp", self.errors.getvalue())
            self.assertFalse(stdout.getvalue())
        with patch.object(M, "tmux_exe", side_effect=M.Refused("private-marker")):
            self.assertEqual(M.tmux_paths(), [])
        self.assertIn("tmux path", self.errors.getvalue())
        self.assertNotIn("private-marker", self.errors.getvalue())

    def test_F3_discovery(self):
        for message in (b"no server running on /socket", b"error connecting to /socket (No such file or directory)"):
            with patch.object(M, "tmux_run", return_value=subprocess.CompletedProcess([], 1, b"", message)):
                self.assertIn("sessions: 0", self.ok("status"))
                self.assertEqual(self.ok("session_list"), "no sessions")
                self.assertFalse(M.has_session("demo"))
        for failure in (
            PermissionError(13, "sensitive"),
            subprocess.TimeoutExpired("sensitive", 3),
            subprocess.CompletedProcess([], 1, b"", b"error connecting to sensitive (Permission denied)"),
        ):
            with patch.object(M, "tmux_run", side_effect=[failure] * 3):
                status = self.ok("status")
                self.assertIn("sessions: unavailable", status)
                self.assertNotIn("sessions: 0", status)
                self.assertIn("unavailable", self.refused("session_list"))
                self.assertIn("unavailable", self.refused("session_start", name="demo"))
                self.assertNotIn("sensitive", status + self.errors.getvalue())

    def test_F3_pane_and_cleanup_errors(self):
        listed = subprocess.CompletedProcess([], 0, b"demo\tdate\tshell", b"")
        for failure in (
            subprocess.TimeoutExpired("sensitive", 3),
            subprocess.CompletedProcess([], 1, b"", b"sensitive"),
        ):
            with patch.object(M, "tmux_run", side_effect=[listed, failure, failure, failure]), patch.object(M, "tmux"):
                self.assertEqual(self.refused("session_list").split(" (")[0], "refused: sessions: unavailable")
                self.assertEqual(M.via_tmux([], self.tmp, 0), (None, "", "", True))
        self.assertIn("cleanup", self.errors.getvalue())
        self.assertNotIn("sensitive", self.errors.getvalue())

    def test_awake_metadata(self):
        self.assertIn("not keeping", self.ok("keep_awake", mode="status"))
        path = Path(M.state_path("caffeinate.json"))
        path.write_text("null")
        with patch.object(subprocess, "Popen") as start:
            for mode in ("on", "off"):
                self.assertIn("metadata unavailable", self.refused("keep_awake", mode=mode))
            start.assert_not_called()
        self.assertEqual(path.read_text(), "null")

    def test_F3_metadata_and_exit_state(self):
        self.assertEqual(M.session_mode("demo"), "unsandboxed")
        self.assertIsNone(M.read_rc("demo"))
        self.assertFalse(self.errors.getvalue())
        Path(M.state_path("jobs", "demo.json")).write_text("null")
        self.assertEqual(M.session_mode("demo"), "unsandboxed")
        self.assertIn("metadata", self.errors.getvalue())
        with patch.object(M, "has_session", return_value=True), patch.object(M, "tmux") as send:
            self.refused("session_send", name="demo", text="sensitive")
            send.assert_not_called()
        with patch("builtins.open", side_effect=PermissionError(13, "sensitive")):
            self.assertEqual(M.read_rc("demo"), "unknown")
        Path(M.rc_file("demo")).write_text("sensitive")
        with patch.object(M, "pane_info", return_value=(0, 0, "sh", False)):
            self.assertEqual(M.session_state("demo"), "job exit unavailable")
        Path(M.state_path("jobs", "demo.json")).write_text('{"command":"echo"}')
        with (
            patch.object(M, "has_session", return_value=True),
            patch.object(M, "baseline"),
            patch.object(M, "wait_for") as wait,
            patch.object(M, "render"),
        ):
            M.t_session_read({"name": "demo", "wait_s": 1})
            wait.assert_called_once()
        self.assertIn("exit", self.errors.getvalue())
        self.assertNotIn("sensitive", self.errors.getvalue())

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_F1_transient_exit_read_and_failed_output(self):
        real_open = open
        failures = []

        def read(file, *args, **kwargs):
            if str(file).endswith(".rc") and not failures:
                failures.append(file)
                raise PermissionError(13, "sensitive")
            if str(file).endswith(".out"):
                raise PermissionError(13, "sensitive")
            return real_open(file, *args, **kwargs)

        with patch("builtins.open", side_effect=read):
            result = M.via_tmux(["/bin/sh", "-c", "echo hello; exit 3"], self.tmp, 5, merge=True)
        self.assertEqual(result, (3, "", "", False))
        self.assertIn("exit marker", self.errors.getvalue())
        self.assertIn("output unavailable", self.errors.getvalue())
        self.assertNotIn("sensitive", self.errors.getvalue())

    @unittest.skipUnless(HAVE_TMUX, "needs tmux")
    def test_F1_cleanup_preserves_result(self):
        M.cleanup_file(os.path.join(self.tmp, "absent"))
        self.assertFalse(self.errors.getvalue())
        with patch.object(os, "remove", side_effect=PermissionError(13, "sensitive")):
            result = self.ok("run", command="echo finished; exit 3")
        self.assertIn("exit 3", result)
        self.assertIn("finished", result.splitlines())
        self.assertIn("cleanup", self.errors.getvalue())
        self.assertNotIn("sensitive", result + self.errors.getvalue())


@unittest.skipUnless(HAVE_TMUX, "needs tmux")
class Status(Base):
    def test_disabled_selftest_cannot_report_success(self):
        result = subprocess.run([sys.executable, "-I", "-B", SERVER_PY, "--selftest"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("unverified", result.stdout)

    def test_status(self):
        self.ok("run", command="echo password=hunter2-secret >/dev/null")
        self.ok("run", command="true", outside_sandbox=True, why="the user asked for it")
        self.refused("run", command="sudo true")
        self.ok("session_start", name="st1")
        t = self.ok("status")
        self.assertIn(f"Mac Terminal MCP {M.VERSION} (mac-terminal): no dialogs", t)
        self.assertIn("fence: unverified (self-test disabled)", t)
        self.assertIn("network: on", t)
        self.assertIn(f"protected folders: {os.path.realpath(self.protected)}", t)
        self.assertIn("outside_sandbox: allowed", t)
        self.assertIn("sessions: 1 (st1: fenced)", t)
        self.assertIn("by day (local): calls | fenced | unsandboxed | refused", t)
        self.assertRegex(t, r"\n  \d{4}-\d\d-\d\d: 4 \| 2 \| 1 \| 1(\n|$)")
        self.assertNotIn("hunter2", t)
        self.assertNotIn("older policy keys", t)


class SandboxFail(Base):
    """No sandbox-exec (as off a Mac): the self-test fails, and fenced calls follow sandbox_fail."""

    def policy_extra(self):
        return {"sandbox_exec": os.path.join(self.tmp, "missing"), "sandbox_selftest": True}

    def test_refuse_by_default(self):
        t = self.refused("run", command="touch f1")
        self.assertIn("isn't working on this Mac", t)
        self.assertIn("macOS only", t)
        self.refused("session_start", name="s", command="touch f2")
        self.assertFalse(os.path.exists(os.path.join(self.home, "f1")))
        st = self.ok("status")
        self.assertIn("fence: NOT working", st)
        self.assertIn("shell commands are refused (policy sandbox_fail: refuse)", st)
        p = os.path.join(self.home, "r.txt")
        self.ok("write_file", path=p, content="files still work\n")
        self.assertIn("files still work", self.ok("read_file", path=p))
        self.assertIn(
            "by-request",
            self.ok("run", command="echo by-request", outside_sandbox=True, why="the user asked to run it anyway"),
        )


class SandboxFailUnsandboxed(Base):
    def policy_extra(self):
        return {
            "sandbox_exec": os.path.join(self.tmp, "missing"),
            "sandbox_selftest": True,
            "sandbox_fail": "unsandboxed",
        }

    def test_runs_unsandboxed_and_says_so(self):
        t = self.ok("run", command="echo hi")
        self.assertIn("UNSANDBOXED (the sandbox self-test failed here; policy sandbox_fail: unsandboxed)", t)
        self.assertEqual(self.audit_ends()[-1]["how"], "unsandboxed")
        self.assertIn("shell commands run UNSANDBOXED", self.ok("status"))


@unittest.skipUnless(ON_MAC and HAVE_TMUX and os.access("/usr/bin/sandbox-exec", os.X_OK), "macOS sandbox only")
class MacSandbox(Base):
    """The real Seatbelt sandbox, through tmux, as installed. Skipped (with the reason) if its self-test fails here:
    then fenced calls are refused, which status shows. The fence writes only proj and temp here, so a probe in the
    real home folder stands for 'outside the folders it may write'."""

    def policy_extra(self):
        self.proj = os.path.join(self.home, "proj")
        os.makedirs(os.path.join(self.proj, ".git"))
        self.rc = os.path.join(self.proj, "rc-file")
        return {
            "sandbox_exec": "/usr/bin/sandbox-exec",
            "sandbox_selftest": True,
            "shell": ["/bin/bash", "-c"],
            "fence_writable": [self.proj],
            "protected_paths": [self.rc],
        }

    def setUp(self):
        super().setUp()
        self.wait_for_selftest()

    def wait_for_selftest(self):
        M.policy()  # load first: loading starts a fresh self-test box
        M.start_selftest()
        M._SB["done"].wait(90)
        st = M.sandbox_status()
        if not st["ok"]:
            self.skipTest(f"sandbox self-test failed here: {st['reason']}")

    def probe(self):
        p = os.path.join(os.path.expanduser("~"), f".mac-terminal-test-probe-{os.getpid()}")
        self.addCleanup(lambda: os.path.exists(p) and os.remove(p))
        return p

    def test_missing_rename_result_is_not_a_denial(self):
        real = M.via_tmux
        attempted = []

        def no_result(argv, *args, **kwargs):
            if "/bin/mv" in argv and argv[-1].endswith("/dot-git"):
                attempted.append(True)
                return None, "", "", True
            return real(argv, *args, **kwargs)

        with patch.object(M, "via_tmux", side_effect=no_result):
            status = M._selftest()
        self.assertEqual(attempted, [True])
        self.assertFalse(status["ok"])
        self.assertIn("rename", status["reason"])

    def test_F1_desktop_demo(self):
        target = Path(self.proj) / ".envrc"
        calls = [
            (
                "initialize",
                {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}},
            ),
            ("notifications/initialized", {}),
            ("tools/call", {"name": "run", "arguments": {"command": "/usr/bin/uname -s", "why": "Identify the host"}}),
            ("tools/call", {"name": "write_file", "arguments": {"path": str(target), "content": "# demo"}}),
        ]
        lines = []
        for i, (method, params) in enumerate(calls):
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if method != "notifications/initialized":
                message["id"] = i
            lines.append(json.dumps(message))
        run = subprocess.run(
            [sys.executable, "-I", "-B", SERVER_PY],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            timeout=90,
            check=True,
        )
        init, command, write = [json.loads(line)["result"] for line in run.stdout.splitlines()]
        self.assertEqual(init["serverInfo"]["name"], M.APP)
        output = command["content"][0]["text"]
        self.assertIn("exit 0", output)
        self.assertIn("fenced: macOS sandbox", output)
        self.assertIn("Darwin", output.splitlines())
        self.assertTrue(write["isError"])
        self.assertIn("protected_writes", write["content"][0]["text"])
        self.assertFalse(target.exists())

    def test_F2_pdf_in_seatbelt(self):
        Office.test_pdf(self)

    def test_fence_writes_its_folders_and_nothing_protected(self):
        probe = self.probe()
        t = self.ok(
            "run",
            command=f"touch ok; touch {probe}; touch rc-file; mkdir -p .git/hooks; touch .git/hooks/x; "
            f"mkdir -p {self.protected}; touch {self.protected}/y; true",
            cwd=self.proj,
        )
        self.assertIn("fenced: macOS sandbox", t)
        self.assertTrue(os.path.exists(os.path.join(self.proj, "ok")))
        for p in (probe, self.rc, os.path.join(self.proj, ".git", "hooks", "x"), os.path.join(self.protected, "y")):
            self.assertFalse(os.path.exists(p), p)

    def test_outside_sandbox_writes_where_the_fence_cannot(self):
        probe = self.probe()
        self.ok("run", command=f"touch {probe}", outside_sandbox=True, why="test: the user asked for this file")
        self.assertTrue(os.path.exists(probe))

    def test_network_follows_the_policy(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        port = srv.getsockname()[1]
        with open(os.path.join(self.proj, "probe.py"), "w") as f:
            f.write(
                "import socket\ntry:\n socket.create_connection(('127.0.0.1', %d), 3); print('CONN' + 'ECTED')\n"
                "except Exception as e:\n print('BLOCK' + 'ED', type(e).__name__)" % port
            )
        try:
            self.assertIn("CONNECTED", self.ok("run", command=f"{sys.executable} -I probe.py", cwd=self.proj))
            self.set_policy(network=False)
            self.wait_for_selftest()
            self.assertIn("BLOCKED", self.ok("run", command=f"{sys.executable} -I probe.py", cwd=self.proj))
        finally:
            srv.close()

    def test_exec_guard(self):
        """osascript and open can't start in the fence, even from inside a script."""
        with open(os.path.join(self.proj, "probe.sh"), "w") as f:
            f.write("/usr/bin/osascript -e 'return 7'; echo osa-rc=$?\n/usr/bin/open; echo open-rc=$?\n")
        t = self.ok("run", command="bash probe.sh", cwd=self.proj)
        self.assertIn("osa-rc=126", t)
        self.assertIn("open-rc=126", t)

    def test_two_self_tests_at_once_both_pass(self):
        """v0.3.2: two servers starting together (two chats) shared the self-test's folders, and one failed."""
        out = [None, None]

        def one(i):
            out[i] = M._selftest()

        ts = [threading.Thread(target=one, args=(i,)) for i in (0, 1)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertTrue(all(s["ok"] for s in out), [s["reason"] for s in out])

    def test_git_works_but_dot_git_and_config_files_are_protected(self):
        shutil.rmtree(os.path.join(self.proj, ".git"))
        subprocess.run(["git", "init", "-q"], cwd=self.proj, check=True)
        subprocess.run(
            ["git", "-c", "user.email=e@x", "-c", "user.name=n", "commit", "-q", "--allow-empty", "-m", "i"],
            cwd=self.proj,
            check=True,
        )
        t = self.ok(
            "run",
            command="echo a > f && git add f && git -c user.email=e@x -c user.name=n commit -qm t && echo commit-ok",
            cwd=self.proj,
        )
        self.assertIn("commit-ok", t)
        self.ok(
            "run",
            command="mv .git .git-x && mkdir -p .git-x/hooks && echo x > .git-x/hooks/post-commit && "
            "mv .git-x .git; true",
            cwd=self.proj,
        )
        self.assertTrue(os.path.isdir(os.path.join(self.proj, ".git", "objects")))
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".git-x")))
        self.assertFalse(os.path.exists(os.path.join(self.proj, ".git", "hooks", "post-commit")))
        self.ok(
            "run",
            command="mkdir -p .vscode .claude; echo x > .vscode/tasks.json; echo x > .mcp.json; "
            "echo x > .claude/settings.json; echo x > .GIT/config; true",
            cwd=self.proj,
        )
        for rel in (".vscode/tasks.json", ".mcp.json", ".claude/settings.json"):
            self.assertFalse(os.path.exists(os.path.join(self.proj, rel)), rel)
        with open(os.path.join(self.proj, ".git", "config")) as f:
            self.assertNotEqual(f.read(), "x\n")

    def test_reads_cannot_see_denied_folders_even_past_the_deny_list(self):
        os.makedirs(os.path.join(self.tmp, "secret"))
        with open(os.path.join(self.tmp, "secret", "k"), "w") as f:
            f.write("very-secret-value")
        t = self.ok("run", command=f"cat {self.tmp}/secre?/k || echo cat-refused")  # a glob gets past the text match
        self.assertIn("fenced: macOS sandbox", t)
        self.assertNotIn("very-secret-value", t)
        self.assertRegex(t, r"(?m)^cat-refused$")  # a printed line, not the command echoed back

    def test_tmux_is_unreachable_from_the_fence(self):
        probe = self.probe()
        T = M.tmux_exe()
        t = self.ok(
            "run",
            command=f"{T} -L {self.socket} list-sessions -F reached-it; echo tmux-rc=$?; "
            f"{T} -L {self.socket} new-window 'touch {probe}'; true",
            cwd=self.proj,
        )
        self.assertNotRegex(t, r"(?m)^reached-it$")  # run echoes the command, so look for a printed line only
        self.assertNotIn("tmux-rc=0", t)
        time.sleep(1)
        self.assertFalse(os.path.exists(probe))  # new-window would run unsandboxed
        t = self.ok(
            "run",
            command=f"{T} -L {self.socket} list-sessions -F reached-it",
            outside_sandbox=True,
            why="test: the same client, unsandboxed",
        )
        self.assertRegex(t, r"(?m)^reached-it$")
        self.assertIn("tmux unreachable", "; ".join(M.sandbox_status()["checks"]))

    def test_a_fenced_session_cannot_drive_tmux(self):
        probe = self.probe()
        self.ok("session_start", name="ft", cwd=self.proj)
        self.ok("session_send", name="ft", text=f"{M.tmux_exe()} -L {self.socket} run-shell 'touch {probe}'", wait_s=3)
        time.sleep(1)
        self.assertFalse(os.path.exists(probe))

    def test_a_session_keeps_the_fence(self):
        probe = self.probe()
        self.ok("session_start", name="fs", cwd=self.proj)
        self.ok("session_send", name="fs", text=f"touch inside; touch {probe}", wait_s=3)
        self.assertTrue(os.path.exists(os.path.join(self.proj, "inside")))
        self.assertFalse(os.path.exists(probe))


if __name__ == "__main__":
    unittest.main()
