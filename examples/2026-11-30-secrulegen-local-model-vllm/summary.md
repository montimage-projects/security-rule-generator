# Live run: mmt-rule-generator, openai:montimage-dgx-spark

- Date: 2026-11-30T09:25:09Z
- Image: secrulegen:issue58 (sha256:913f739865efb624f9ac7b3af327d9ba90945c70535a258c4194dd2cf73d20a0)
- Model: openai:montimage-dgx-spark
- Model details: {"provider": "openai", "tag": "montimage-dgx-spark"}
- Context window: context_window=131072
- Command (in the container, no Docker socket): `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model openai:montimage-dgx-spark --work /out/work`
- Final status: COMPLETE
- report.md: work/mmt-rule-generator/20261130-084941/report.md

## Rules compiled with -Werror by this script

| compile_rule exit | Verdict | Rule |
|---|---|---|
| 0 | PASS | `rules/230.log4shell_jndi_injection.xml` |
