# AGENTS.md

## Commands
- Install: `uv sync --locked` (uv and Python 3.11+, not pip)
- Test one file: `uv run --locked pytest tests/test_skills.py -q` (add `-k <name>` for one test)
- Test all: `uv run --locked pytest -n auto -q` (about 45 s; without `-n auto` about 4 min)
- Check changed files: `uv run --locked pre-commit run --files <files>` (ruff, mypy, bandit, gitleaks, shellcheck, actionlint, related tests)
- Hooks, once per clone: `pre-commit install && pre-commit install --hook-type pre-push` (push runs the full suite and `scripts/e2e_test.sh`)
- After editing a skill: `skills/<name>/scripts/selftest.sh`, plus the selftests of the skills that reuse its scripts
- Site: `cd landing-page && npm ci && npm run build` whenever `examples/` or `landing-page/` changes

## Constraints
- Never: build or run MMT on macOS or Windows; use the containers the skills pin
- Never: `git commit --no-verify`; a hook that fails on a file you touched is yours to fix
- Never: rewrite or reformat files in existing `examples/` runs or `docs/live-runs/`; their `*.provenance.json` checksums must keep matching
- Never: put host paths, e-mail addresses, keys or tokens in `examples/`
- Never: take ATT&CK, CAPEC or CVE ids from memory; the skills look them up and `check_attack_signal.py` checks them
- Ask first: adding or bumping a dependency (pins in `pyproject.toml` are exact on purpose), adding entries to `.gitleaksignore` or `bandit-baseline.json`
- `check_attack_signal.py`, `references/attack-signal.md` and `scripts/fetch_intel.py` are byte-identical in all six skills: edit one, copy to the other five

## Done when
- `uv run --locked pre-commit run --files <changed files>` and the pre-push hook pass
- A changed skill has its `version` bumped in `SKILL.md` and its `evals/evals.json` in step
- `CHANGELOG.md` has a line under `## Unreleased`
- CLI changes: `.agents/skills/verify-cli/SKILL.md` reports no FAIL; site changes: `.agents/skills/verify-site/SKILL.md` reports no FAIL other than the known F10

## Token Efficiency
- Never re-read files you just wrote or edited. You know the contents.
- Never re-run commands to "verify" unless the outcome was uncertain.
- Don't echo back large blocks of code or file contents unless asked.
- Batch related edits into single operations. Don't make 5 edits when 1 handles it.
- Report results and blockers plainly.
- If a task needs 1 tool call, don't use 3.
