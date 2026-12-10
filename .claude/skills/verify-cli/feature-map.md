# Feature map: secrulegen (CLI)

Rubric for `.claude/skills/verify-cli/SKILL.md`. Keep this file identical to its copy in `.agents/skills/verify-cli/`.
Base: a4e3945 · App type: CLI

| ID | Feature | How to reach | Action | Expected result | Mutates | Source |
|---|---|---|---|---|---|---|
| F1 | Smoke: version, help, list, every subcommand's --help, unknown command, doctor | `bash scripts/e2e_test.sh` | run | exit 0 and the line `e2e: all passed` | no | scripts/e2e_test.sh |
| F2 | List the six skills as JSON | `uv run --locked secrulegen list --json` | run | exit 0; a JSON array of 6 entries | no | README.md:131, scripts/check_image.sh:31 |
| F3 | Environment report as JSON | `uv run --locked secrulegen doctor --json` | run | exit 0, 1 or 2; a JSON object with a `checks` list | no | README.md:132, scripts/check_image.sh:34, src/secrulegen/doctor.py:49-54 |
| F4 | A run with no model is refused | `env -u SECRULEGEN_MODEL SECRULEGEN_WORK="$RUN_DIR/work" uv run --locked secrulegen run mmt-rule-generator verify-unknown --json` | run | exit 64 and `no model configured` in the output | no (work dir under `$RUN_DIR`) | src/secrulegen/models.py:156, src/secrulegen/result.py:27 |
| F5 | A real skill run | `secrulegen run {skill} {input} --json --model $SECRULEGEN_MODEL` | run | not driven: UNVERIFIED (needs SECRULEGEN_MODEL and a provider key; a paid model call) | yes: its work dir | README.md:133 |

Rows F1 to F4 run offline with no model and no MMT build.

Not driven: the container image (`docker build -t secrulegen:dev .` then `scripts/check_image.sh`, README.md:188): the build writes into Docker's storage outside the repo. Run it by hand before a release.
