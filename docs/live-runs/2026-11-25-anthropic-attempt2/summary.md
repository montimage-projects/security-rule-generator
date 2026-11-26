# Live run: mmt-rule-generator, anthropic:claude-sonnet-5-5

- Date: 2026-11-25T22:51:22Z
- Image: secrulegen:dev (sha256:d1b1404c3ec404756f04abfc940eff0c9060ff9b8222713dde87f81fef338add)
- Model: anthropic:claude-sonnet-5-5
- Model details: {"provider": "anthropic", "tag": "claude-sonnet-5-5"}
- Command (in the container, no Docker socket): `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model anthropic:claude-sonnet-5-5 --work /out/work`
- Final status: PARTIAL
- report.md: work/report.md

## Rules compiled with -Werror by this script

| compile_rule exit | Verdict | Rule |
|---|---|---|
| 0 | PASS | `rules/230.log4shell_jndi_http.xml` |
| 0 | PASS | `rules/77.log4shell_attack.xml` |
| 0 | PASS | `rules/222.detect_patient_data_injection.xml` |
