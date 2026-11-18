/mmt-rule-generator 2026 European cold-chain refrigeration attacks (France 11 Oct 2026; Belgium, Luxembourg, Netherlands, Sweden, Estonia, Ireland, Portugal, Poland, Spain, Germany 2 Nov 2026): attackers reached internet-exposed supermarket refrigeration controllers and forced defrost / raised setpoints, spoiling food and in some stores damaging equipment. Write a rule to detect this.

## Step 1 answers (from the user)
- Variant/stage: the Danfoss AK-SM / AK-SC StoreView XML API authentication bypass (CVE-2025-41450; Synacktiv 2023 advisory for EOL AK-SM 800 / AK-SC 255/355) — the admin-access primitive that precedes cooling-parameter changes.
- Protocol/port: HTTP, management ports 80/8080 (443/3443 only when TLS is terminated/decrypted). Match the HTTP request, not a fixed port.
- Rule intent: ATTACK.
- Threshold: single matching request; no rate/window correlation.
- Rule ID: 230.
- PR: no
- Issue: no
