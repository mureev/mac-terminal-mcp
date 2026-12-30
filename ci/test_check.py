"""Run with the workflow tools and its downloaded database, outside the server suite."""

import random
import string
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import check


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base, self.head = Path(tmp.name) / "base", Path(tmp.name) / "head"
        for tree in (self.base, self.head):
            tree.mkdir()
            (tree / "example.py").write_text("eval(first)\n")
            (tree / "requirements.txt").write_text("requests==2.18.0\n")

    def test_gitleaks(self):
        sample = "ghp_" + "".join(random.Random(1).choices(string.ascii_letters + string.digits, k=36))
        for text, expected in (("nothing sensitive", 0), (sample, 23)):
            result = subprocess.run(
                ["gitleaks", "stdin", "--redact", "--exit-code", "23", "--config", check.ROOT / ".gitleaks.toml"],
                input=text,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, expected)
            self.assertNotIn(sample, result.stdout + result.stderr)

    def test_existing_findings_and_new_duplicate(self):
        (self.head / "example.py").write_text("# shifted\neval(first)\n")
        self.assertTrue(check.static_analysis(self.base))
        self.assertFalse(check.compare(check.static_analysis, self.base, self.head))
        (self.head / "example.py").write_text("eval(first)\neval(first)\n")
        self.assertTrue(check.compare(check.static_analysis, self.base, self.head))

    def test_dependency_added(self):
        self.assertFalse(check.compare(check.dependencies, self.base, self.head))
        (self.base / "requirements.txt").unlink()
        self.assertTrue(check.compare(check.dependencies, self.base, self.head))

    def test_incomplete_or_failed_scans_are_errors(self):
        with patch.object(check, "report", return_value={"errors": ["timeout"]}):
            with self.assertRaises(ValueError):
                check.static_analysis(self.head)
        with patch.object(check, "report", return_value={"SchemaVersion": 0}):
            with self.assertRaises(ValueError):
                check.dependencies(self.head)
        with self.assertRaises(subprocess.CalledProcessError):
            check.report(self.head, "false")

    def test_format_only_changed_lines_and_lint(self):
        for tree in (self.base, self.head):
            (tree / "example.py").write_text("a= 1\n")
        check.python_style(self.base, self.head)
        for line, error in (("b= 2", ValueError), ("print(undefined)", subprocess.CalledProcessError)):
            (self.head / "example.py").write_text("a= 1\n" + line + "\n")
            with self.assertRaises(error):
                check.python_style(self.base, self.head)
        (self.head / "example.py").write_text("a = 1\ndef new():\n    pass\n")
        with self.assertRaises(ValueError):
            check.python_style(self.base, self.head)
