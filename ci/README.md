# Change checks

The [workflow](../.github/workflows/checks.yml) compares the pull request merge result
with its target commit. On a push to main it checks the range since the previous tip.
See the Actions summary for counts and the job log for new findings. Scanner errors fail the job.

The target commit supplies the checker and scanner rules for both trees. A policy
change takes effect on subsequent changes. Both test suites run after the scans.
The runner exports regular Git blobs directly and rejects archive filters, scanner
ignore files and links. Missing scanner evidence or a skipped scanner step fails the job.

The workflow itself comes from the proposed merge. Before merging, independently
review workflow changes and verify the actual Actions steps on the current head and
base. Require successful scans, tests and evidence checks even if GitHub allows a
skipped job. The workflow has read-only repository access.

- Bash checks installer syntax with `bash -n install.sh`. Ruff and Semgrep cover the Python configuration helper.
- Gitleaks checks incoming commits, including changes later reverted. Inline allow comments
  are disabled.
- Trivy checks High and Critical vulnerabilities in supported dependency manifests.
  This stdlib project currently has none. It does not assess the Mac's Python or tmux.
- Semgrep runs [three local rules](../.semgrep.yml) over Python. Moving an unchanged
  match within a file is fine. Adding a second copy fails the check.
- Ruff lints all Python (E4, E7, E9, F) and checks formatting across all Python files.
  Use `ruff format --isolated --target-version py39 --line-length 120` on the affected files.
  For existing files review the diff carefully, since formatting can touch enclosing statements.

For a local comparison with the pinned tools, start at the project root with an
up-to-date origin/main merged into HEAD. This shortcut assumes regular files and
no archive attributes or ignore overrides. CI checks those conditions separately.

```bash
(
set -eo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base" "$tmp/head"
git archive origin/main | tar -xf - -C "$tmp/base"
git archive HEAD | tar -xf - -C "$tmp/head"
trivy fs --disable-telemetry --download-db-only
touch "$tmp/empty"
gitleaks git --redact --config "$tmp/base/.gitleaks.toml" --ignore-gitleaks-allow \
  --gitleaks-ignore-path "$tmp/empty" --log-opts="--diff-merges=first-parent origin/main..HEAD"
python3 -I -B "$tmp/base/ci/check.py" "$tmp/base" "$tmp/head"
for tree in base head; do
  python3 -I -B -m unittest discover -s "$tmp/$tree/ci" -v
done
)
```

For a release preview, `git cliff --unreleased --config cliff.toml` prints draft notes.
