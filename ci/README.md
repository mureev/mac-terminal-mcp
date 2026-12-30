# Change checks

The [workflow](../.github/workflows/checks.yml) compares the pull request merge result
with its target commit. On a push to main it checks the range since the previous tip.
See the Actions summary for counts and the job log for new findings. Scanner errors fail the job.

- Bash checks installer syntax with `bash -n install.sh`. Ruff and Semgrep cover the Python configuration helper.
- Gitleaks checks incoming commits, including changes later reverted. Run locally with
  `gitleaks git --config .gitleaks.toml --redact --log-opts="--diff-merges=first-parent origin/main..HEAD"`.
- Trivy checks High and Critical vulnerabilities in supported dependency manifests.
  This stdlib project currently has none. It does not assess the Mac's Python or tmux.
- Semgrep runs [three local rules](../.semgrep.yml) over Python. Moving an unchanged
  match within a file is fine. Adding a second copy fails the check.
- Ruff lints all Python (E4, E7, E9, F) and checks formatting across all Python files.
  Use `ruff format --isolated --target-version py39 --line-length 120` on the affected files.
  For existing files review the diff carefully, since formatting can touch enclosing statements.

To replay with the pinned workflow tools, run from the project root against committed files:

```bash
(
set -eo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/base" "$tmp/head"
git archive origin/main | tar -xf - -C "$tmp/base"
git archive HEAD | tar -xf - -C "$tmp/head"
trivy fs --disable-telemetry --download-db-only
python3 -B -m unittest discover -s ci -v
python3 -B ci/check.py "$tmp/base" "$tmp/head"
)
```

For a release preview, `git cliff --unreleased --config cliff.toml` prints draft notes.
