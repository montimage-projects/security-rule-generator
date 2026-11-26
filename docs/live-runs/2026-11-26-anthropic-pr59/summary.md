# Live run: mmt-rule-generator, anthropic:claude-sonnet-5-5

- Date: 2026-11-26T07:42:22Z
- Image: secrulegen:pr59 (sha256:125438c16220288bc25cac3dac8771546f5470fbb463804ae19b04a40d668f90)
- Model: anthropic:claude-sonnet-5-5
- Model details: {"provider": "anthropic", "tag": "claude-sonnet-5-5"}
- Command (in the container, no Docker socket): `secrulegen run mmt-rule-generator 'CVE-2021-44228' --unattended --json --model anthropic:claude-sonnet-5-5 --work /out/work`
- Final status: PARTIAL
- report.md: work/report.md

## Rules compiled with -Werror by this script

| compile_rule exit | Verdict | Rule |
|---|---|---|
| 0 | PASS | `rules/230.log4shell_jndi_http.xml` |
