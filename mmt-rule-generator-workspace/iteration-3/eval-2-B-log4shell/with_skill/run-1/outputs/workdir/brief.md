# MMT Rule Generator Brief

## Input
- **CVE**: CVE-2021-44228 (Log4Shell)
- **Attack**: Log4j JNDI Lookup Injection (Log4Shell)

## Decisions

| Decision | Value |
|----------|-------|
| Rule intent | ASSUMED: ATTACK (match the attack pattern) |
| Protocol/Port | ASSUMED: LDAP (port 389/636) and HTTP (port 80/443/8080) — JNDI lookup via LDAP |
| Thresholds | ASSUMED: None (single occurrence detection) |
| Open PR | ASSUMED: no (unattended run) |
| File Issue | ASSUMED: no (unattended run) |

## Notes
- Unattended run — all unanswered points marked ASSUMED
- No human available to confirm brief
