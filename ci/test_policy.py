"""Exercise the actual Bash steps with a disposable repository and runner directory."""

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

import check


class Policy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.runner = Path(tmp.name)
        self.repo = self.runner / "repo"
        self.repo.mkdir()
        self.env = dict(os.environ, RUNNER_TEMP=tmp.name, GITHUB_STEP_SUMMARY=str(self.runner / "summary"))
        self.env.update(BASE="before", GITHUB_SHA="after")
        self.env.update(EXPORTED="success", INSTALLED="success", SECRETS="success", COMPARED="success")

    def step(self, name):
        workflow = (check.ROOT / ".github/workflows/checks.yml").read_text()
        block = workflow.split("      - name: " + name, 1)[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(block.split("run: |\n", 1)[1])
        return subprocess.run(["bash", "-c", script], cwd=self.repo, env=self.env, capture_output=True).returncode

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", "-c", "commit.gpgsign=false", *args],
            cwd=self.repo,
            text=True,
        ).strip()

    def test_candidate_cannot_relax_secret_rules(self):
        self.git("init", "-q")
        rules = self.repo / ".gitleaks.toml"
        rules.write_text('[[rules]]\nid="fixture"\ndescription="fixture"\nregex="fixture[0-9]{6}"\n')
        (self.repo / "install.sh").touch()
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.env["BASE"] = self.git("rev-parse", "HEAD")
        rules.write_text(rules.read_text().replace("fixture", "other"))
        (self.repo / "example.py").write_text('value = "fixture123456"  # gitleaks:allow\n')
        self.git("add", ".")
        self.git("commit", "-qm", "head")
        self.env["GITHUB_SHA"] = self.git("rev-parse", "HEAD")
        self.assertEqual(self.step("Export tracked"), 0)
        self.assertEqual(self.step("Scan incoming"), 23)
        self.assertFalse((self.runner / "secrets-ok").exists())
        self.git("checkout", "-q", "--detach", self.env["BASE"])
        (self.repo / "example.py").write_text("value = 1\n")
        self.git("add", ".")
        self.git("commit", "-qm", "clean")
        self.env["GITHUB_SHA"] = self.git("rev-parse", "HEAD")
        self.assertEqual(self.step("Scan incoming"), 0)

    def test_skipped_steps_and_missing_evidence(self):
        report = self.runner / "report"
        lines = ["Semgrep: 0 base, 0 current, 0 new", "Trivy: 0 base, 0 current, 0 new", "Ruff passed"]
        report.write_text("\n".join(lines))
        gate = "Require evidence"
        self.assertNotEqual(self.step(gate), 0)
        (self.runner / "secrets-ok").write_text("Gitleaks passed for before..after\n")
        self.assertEqual(self.step(gate), 0)
        for key in ("EXPORTED", "INSTALLED", "SECRETS", "COMPARED"):
            for status in ("skipped", "failure", ""):
                with self.subTest(key=key, status=status):
                    self.env[key] = status
                    self.assertNotEqual(self.step(gate), 0)
            self.env[key] = "success"
        for omitted in lines:
            with self.subTest(omitted=omitted):
                report.write_text("\n".join(line for line in lines if line != omitted))
                self.assertNotEqual(self.step(gate), 0)
