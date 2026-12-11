# Contributing to security-rule-generator

Thank you for your interest in this project. It holds six agent skills that write and review tested network detection rules (mmt-security, Snort 3, Suricata 7), `secrulegen` (a Python library and CLI that runs the skills headless), worked example runs and the landing-page site. Contributions of every kind are welcome: skill fixes, new example runs, `secrulegen` changes, site and documentation improvements.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By taking part you agree to uphold it.

**Security issues:** do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Ways to contribute

- **Report a bug** with the bug report template: say which skill (and its version from `SKILL.md`) or `secrulegen` version, the input, the report's status line and the engine.
- **Request a feature** or a new skill with the feature request template.
- **Complain about a rule.** `mmt-rule-review` takes a one-sentence complaint or a JSON feedback report; the schema is [`skills/mmt-rule-review/assets/rule-feedback.schema.json`](skills/mmt-rule-review/assets/rule-feedback.schema.json), with a minimal and a full example next to it.
- **Open a pull request** (see below).

## Development setup

Python 3.11 or later and [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/montimage-projects/security-rule-generator.git
cd security-rule-generator
uv sync --locked
uv run pytest -q
```

The tests use a scripted model: no API key, no network, no MMT build. [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) covers the rest: test markers, skill selftests, property tests, the container image and the site.

MMT builds and runs only on Linux. On macOS or Windows, run engines in the containers the skills pin, or in the [container image](docs/DEPLOYMENT.md#container-image); never build MMT on the host.

## Changing a skill

- Edit `skills/<name>/SKILL.md`, its `references/` or `scripts/`, then run `skills/<name>/scripts/selftest.sh`.
- Keep `skills/<name>/evals/evals.json` in step with what the skill now does.
- Bump the `version` in the `SKILL.md` frontmatter. Skill versions are independent of the `secrulegen` version.
- The converters and the reviewer reuse the generators' scripts (see the README's *Dependencies*): a change to a generator script can break them, so run their selftests too.
- Never take ATT&CK technique ids, CAPEC ids or CVE ids from memory: the skills look them up in the research step and `check_attack_signal.py` checks them.
- `check_attack_signal.py`, `references/attack-signal.md` and `scripts/fetch_intel.py` are shipped byte-identical in all six skills (`tests/test_attack_signal.py` enforces it): edit one copy, then copy it to the other five.

## Adding an example run

- One dated folder per run: `examples/YYYY-MM-DD-<short-name>/`, laid out as described in [examples/README.md](examples/README.md), with a row in that file's run table.
- Keep the provenance files of the traces (`*.provenance.json`) next to them.
- No host paths (`/Users/…`, `/home/…`), personal e-mail addresses, API keys, tokens or other secrets. Use `~` or a placeholder such as `<workspace>`.
- Map the run folder to an attack in `ATTACK_OF` in [`landing-page/scripts/build-catalog.mjs`](landing-page/scripts/build-catalog.mjs) and give that attack a note, tags and public references in `landing-page/data/attack-references.json`. Without them the site build stops with an error. A run whose rules are not catalog rules (an engine experiment, a duplicate of a stock rule) goes in `NOT_IN_CATALOG` in the same script, with a reason. The build also rejects host paths and other run detail (its `LEAKS` check). Run `cd landing-page && npm run build` before you open the PR.

## Pull request process

1. Branch from `main` (for example `fix/snort-content-modifiers` or `feat/secrulegen-timeout`). One topic per pull request.
2. Use conventional commit messages: `feat(scope): …`, `fix(scope): …`, `test: …`, `docs: …`, `chore: …`.
3. Add a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md), ending with the issue or PR number and your handle, like the existing entries.
4. Make sure CI is green: on a pull request it re-runs both pre-commit stages over your diff (the full suite and `scripts/e2e_test.sh` included) and the static analysis in `.github/workflows/code-analysis.yml`; pushes to `main` run `uv run --locked pytest -n auto -q` on Python 3.11 and 3.12.
5. Fill in the pull request template checklist.

Ruff (lint and format), mypy, bandit, gitleaks, shellcheck and actionlint run as pre-commit hooks. Install them once per clone with `pre-commit install && pre-commit install --hook-type pre-push`, and never commit with `--no-verify`.

## Licence

By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE), the licence of this repository. Each skill also ships its own `LICENSE` file.
