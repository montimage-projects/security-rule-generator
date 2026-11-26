# Live run: mmt-rule-generator, anthropic:claude-sonnet-5-5

- Date: 2026-11-25T22:58:59Z
- Image: secrulegen:dev (sha256:a3957d6e3ae30a904d494ca11c5552a54dee972e24ff11c23542bf7af1379e70)
- Model: anthropic:claude-sonnet-5-5
- Model details: {"provider": "anthropic", "tag": "claude-sonnet-5-5"}
- Command (in the container, no Docker socket): `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model anthropic:claude-sonnet-5-5 --work /out/work`
- Final status: PARTIAL
- report.md: `report.md` in this curated evidence directory (copied from `work/report.md`)

## Rules compiled with -Werror by this script

| compile_rule exit | Verdict | Rule |
|---|---|---|
| 0 | PASS | `rules/230.log4shell_jndi_lookup.xml` |

Curation note: the bulky packet captures and comparison outputs stay out of the repository. The curated record keeps the model/result/report/questions, the produced rule, the preflight and stderr output, and the independent compile verdict.
