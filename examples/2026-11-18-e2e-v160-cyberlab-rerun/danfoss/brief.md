# Brief — Danfoss AK-SM / AK-SC StoreView XML API authentication bypass

Context: 2026 European cold-chain refrigeration attacks (France 11 Oct 2026; BE, LU, NL, SE, EE, IE, PT, PL, ES, DE 2 Nov 2026).
Attackers reached internet-exposed supermarket refrigeration controllers and forced defrost / raised
setpoints, spoiling food and in some stores damaging equipment.

- Variant/stage: Danfoss AK-SM / AK-SC StoreView XML API authentication bypass (CVE-2025-41450;
  Synacktiv 2023 advisory for EOL AK-SM 800 / AK-SC 255/355) — the admin-access primitive that precedes
  cooling-parameter changes.
- Protocol/port: HTTP; management ports 80/8080 (443/3443 only when TLS is terminated/decrypted).
  Match the HTTP request, not a fixed port.
- Intent: ATTACK
- Threshold: single matching request; no rate/window correlation.
- ID: 230 (user-supplied; `next_rule_id.sh --check 230` → FREE 230)
- PR: no
- Issue: no
- MMT-DPI: v1.7.10 (fd93012d)
- Lab: cyberlab available via asm (github:montimage-projects/cyberlab:skills/cyberlab); acquire only when traffic is needed.
- Mode: unattended (questions → questions.md)
