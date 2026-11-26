# Live run: mmt-rule-generator, anthropic:claude-sonnet-5-5

- Date: 2026-11-26T22:25:13Z
- Image: secrulegen:issue57 (sha256:477991281f0a3fafaebcfdc3aa1fa1786dfed39227eb29e5a8d5c7a351b2431a)
- Model: anthropic:claude-sonnet-5-5
- Model details: {"provider": "anthropic", "tag": "claude-sonnet-5-5"}
- Command (in the container, host Docker socket mounted): `secrulegen run mmt-rule-generator 'T1110.001 — password guessing against an FTP server: many failed logins (530 replies) from one client within a short time' --unattended --json --model anthropic:claude-sonnet-5-5 --work <run dir>/work --checkout <run dir>/mmt-security`
- doctor: doctor_exit=0
- Final status: COMPLETE
- report.md: work/report.md

## Rules compiled with -Werror by this script

| compile_rule exit | Verdict | Rule |
|---|---|---|
| 0 | PASS | `rules/230.ftp_password_guessing.xml` |
