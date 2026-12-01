# Development

How to set up the repository, run the tests and work on the skills, `secrulegen`, the container image and the site. For contribution rules (branches, commits, changelog) see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Prerequisites

| Tool | Needed for |
|---|---|
| Python 3.11 or later | `secrulegen`, the skills' Python scripts, the tests |
| [uv](https://docs.astral.sh/uv/) (CI pins 0.13.9) | the virtual environment and the lock file `uv.lock` |
| Docker | skill selftests that start containers, the engines (MMT, Snort 3.7.3.0, Suricata 7.0.17), cyberlab labs, the container image |
| Node.js 22.20 or later | the landing page and `npx skills` |
| [z3](https://github.com/Z3Prover/z3) (optional) | the invariant models in `verification/` |

MMT builds and runs on Linux only. On macOS or Windows, run it in the containers the skills pin or in the [container image](DEPLOYMENT.md#container-image); never build MMT on the host.

## Setup

```bash
git clone https://github.com/montimage-projects/security-rule-generator.git
cd security-rule-generator
uv sync --locked          # .venv with secrulegen and the dev group (pytest, hypothesis)
uv run secrulegen list    # the six skills, read from skills/
```

## Tests

```bash
uv run pytest -q                   # what CI runs (Python 3.11 and 3.12)
uv run pytest -q -m "not slow"     # skip the wheel build + clean-venv install (tests/test_packaging.py)
uv run pytest -q tests/test_verify.py
```

- **No model, no network.** The tests drive the agent with a scripted model from `secrulegen.testing` (`scripted_model`, `tool_call`, `say`), so they need no provider key and no MMT build.
- **The `slow` marker** builds the wheel and installs it in a clean virtual environment (`pyproject.toml`, `[tool.pytest.ini_options]`).
- **Docs are tested.** `tests/test_docs_example.py` and some property tests read `docs/api.md`: keep its examples runnable.
- **One property test per fixed bug.** A bug fix comes with a [hypothesis](https://hypothesis.readthedocs.io/) test named `tests/test_property_bug_<sha>_<topic>.py`, where `<sha>` is the fixing commit (for example `test_property_bug_c612d71_clock12_warning.py`).
- **Invariant models.** `verification/INV-*.smt2` model an invariant of the code (each file names the lines it models). Check one with `z3 verification/INV-008.smt2`; the expected answer is `unsat`.
- **Benchmarks.** `bench/bench.py` times the skills' parsers and checkers on frozen inputs listed in `bench/inputs.txt`. Scenarios: `parse_snort`, `parse_suricata`, `attack_signal`, `checks_table`, `skills_list`.

  ```bash
  uv run python bench/bench.py golden parse_snort     # print the output once
  uv run python bench/bench.py time parse_snort 10    # 2 warm-up runs, then 10 timed runs (JSON)
  ```

## Working on a skill

Each skill is a folder under `skills/` (layout in the README's *Layout* section). After a change:

1. Run its selftest: `skills/<name>/scripts/selftest.sh`. The selftests use stub engines in a scratch tree, so most cases need no container.
2. If the skill is reused by others (the converters and `mmt-rule-review` call `mmt-rule-generator`'s and `snort-rule-generator`'s scripts), run their selftests too.
3. Update `skills/<name>/evals/evals.json` when the expected behaviour changes.
4. Bump `version` in the `SKILL.md` frontmatter.
5. To compare models on the evals: `uv run secrulegen eval --model PROVIDER:MODEL --model PROVIDER:MODEL --skill <name>` (results in `eval-results/<timestamp>/`).
6. A real run worth keeping goes under `examples/` as a dated bundle (see [CONTRIBUTING.md](../CONTRIBUTING.md#adding-an-example-run)).

## Container image

```bash
docker build -t secrulegen:dev .
scripts/check_image.sh secrulegen:dev     # list, doctor, read-only skills, cyberlab probe, a -Werror compile, no gh auth
scripts/live_run.sh --help                # one unattended run with a real model, with its evidence
```

Build arguments, pins and runtime options are in [DEPLOYMENT.md](DEPLOYMENT.md). Real-model runs are recorded in [live-runs.md](live-runs.md).

## Landing page

```bash
cd landing-page
npm install
npm run dev       # http://localhost:5173, regenerates the catalog first
npm run build     # catalog, type check, static build, prerender, dist check
```

`scripts/build-catalog.mjs` builds the rule catalog from `examples/*/rules/` and each run's `report.md`. The build stops when a run folder has no `ATTACK_OF` entry in that script (a run whose rules are not catalog rules is listed with a reason in `NOT_IN_CATALOG` instead) or no entry in `data/attack-references.json`, and when the generated catalog matches a `LEAKS` pattern (host paths, digests, lab-run ids and other run detail). See [landing-page/README.md](../landing-page/README.md).

## Code style

No linter or formatter is configured yet. Follow the style of the surrounding code: type hints in `src/secrulegen/`, `set -euo pipefail` and a usage header in shell scripts.

## Commits and changelog

- Conventional commits: `feat(scope): …`, `fix(scope): …`, `test: …`, `docs: …`, `chore(release): vX.Y.Z`.
- Every user-visible change adds a line under `## Unreleased` in [CHANGELOG.md](../CHANGELOG.md), ending with `(#N) @handle`.
