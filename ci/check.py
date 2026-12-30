"""Compare two exported trees using the same scanners, rules and vulnerability database."""

import difflib
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def report(tree, *command):
    data = subprocess.check_output(command, cwd=tree)
    return json.loads(data)


def dependencies(tree):
    scan = report(tree, "trivy", "fs", "--config", ROOT / "trivy.yaml", "--disable-telemetry", "--skip-db-update", ".")
    # Trivy omits Results for trees without dependency manifests.
    if scan["SchemaVersion"] != 2 or scan["ArtifactType"] != "filesystem":
        raise ValueError("unexpected Trivy report")
    return Counter(
        (result["Target"], item["PkgName"], item["InstalledVersion"], item["VulnerabilityID"])
        for result in scan.get("Results", [])
        for item in result.get("Vulnerabilities", [])
        if item["Severity"] in {"CRITICAL", "HIGH"}
    )


def sources(tree):
    paths = sorted(path.relative_to(tree) for path in tree.rglob("*.py"))
    if not paths or any(path.is_symlink() for path in tree.rglob("*")):
        raise ValueError("expected an exported Python project with no symbolic links")
    return paths


def static_analysis(tree):
    files = sources(tree)
    scan = report(
        tree,
        "semgrep",
        "scan",
        "--strict",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-rewrite-rule-ids",
        "--config",
        ROOT / ".semgrep.yml",
        "--json",
        "--",
        *files,
    )
    if scan["errors"] or set(map(Path, scan["paths"]["scanned"])) != set(files):
        raise ValueError("incomplete Semgrep scan")
    matches = Counter()
    for hit in scan["results"]:
        path = Path(hit["path"])
        # Match the code, not its line number. Community Edition omits fingerprints.
        code = (tree / path).read_bytes()[hit["start"]["offset"] : hit["end"]["offset"]]
        matches[hit["check_id"], path, code] += 1
    return matches


def changed_lines(before, after, *, include_gaps=False):
    changes = difflib.SequenceMatcher(None, before, after, autojunk=False)
    for tag, _, _, start, end in changes.get_opcodes():
        if tag in {"insert", "replace"}:
            yield from range(start + 1, end + 1)
        elif include_gaps and tag == "delete":
            # Ruff would insert a missing separator here.
            yield end + 1


def python_style(base, head):
    options = ["--isolated", "--target-version", "py39", "--no-cache"]
    files = sources(head)
    subprocess.run(
        ["ruff", "check", *options, "--select", "E4,E7,E9,F", "--output-format", "concise", "--", *files],
        cwd=head,
        check=True,
    )
    failed = False
    for path in files:
        before = (base / path).read_bytes().splitlines(True) if (base / path).exists() else []
        source = (head / path).read_bytes()
        after = source.splitlines(True)
        changed = set(changed_lines(before, after))
        if not changed:
            continue
        # --range can expand a single changed comment to an entire existing dictionary.
        formatted = subprocess.check_output(
            ["ruff", "format", *options, "--line-length", "120", "--stdin-filename", path, "-"],
            cwd=head,
            input=source,
        )
        violations = changed.intersection(changed_lines(formatted.splitlines(True), after, include_gaps=True))
        if violations:
            print(f"Ruff format {path} lines {sorted(violations)}")
            failed = True
    if failed:
        raise ValueError("format the changed lines with Ruff")


def summary(message):
    print(message)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(message, file=out)


def compare(scanner, base, head):
    previous = scanner(base)
    current = scanner(head)
    added = current - previous
    name = "Semgrep" if scanner is static_analysis else "Trivy"
    summary(f"{name}: {sum(previous.values())} base, {sum(current.values())} current, {sum(added.values())} new")
    for item in added:
        # Never publish matched code or scanner JSON.
        print("  New:", *(item[:2] if scanner is static_analysis else item))
    return bool(added)


if __name__ == "__main__":
    base, head = map(Path, sys.argv[1:])
    failed = False
    for scan in (static_analysis, dependencies):
        failed |= compare(scan, base, head)
    python_style(base, head)
    summary("Ruff passed (lint all Python, format changed ranges)")
    sys.exit(int(failed))
