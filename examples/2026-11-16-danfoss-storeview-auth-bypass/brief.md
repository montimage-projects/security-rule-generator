# Brief — 2026 European cold-chain refrigeration attack

ID: 230
Attack: 2026 European cold-chain hacks (France 11 Oct 2026; Belgium, Luxembourg,
Netherlands, Sweden, Estonia, Ireland, Portugal, Poland, Spain, Germany 2 Nov 2026).
Attackers reached internet-exposed refrigeration controllers and forced defrost /
raised setpoints, spoiling food and in some stores causing equipment damage.

Variant/stage to detect: Danfoss AK-SM / AK-SC StoreView XML API authentication
bypass (CVE-2025-41450; Synacktiv 2023 advisory for EOL AK-SM 800/AK-SC 255/355).
The request is `POST /xml.cgi` with an XML `<cmd ... action="getauth" ...>` body and
the hidden service-path attribute `eds_only="1"` or `quantum_only="1"`.
This is the documented admin-access primitive that precedes cooling-parameter changes.

Protocol/port: HTTP, management ports 80/8080 (also 443/3443 when TLS is terminated
or decrypted). Rule matches the HTTP request, not a fixed port.

Rule intent: ATTACK
Threshold: single matching request; no rate/window correlation.
Evidence: no repo or public pcap for this incident; lab-generated HTTP flow using the
published PoC request. Benign: normal HTTP traffic and a normal `getauth` login
without `eds_only` / `quantum_only`.
PR: no
Issue: no

ASSUMED: The 2026 campaign's exact initial vector is not officially confirmed (ANSSI
described weak passwords / direct internet exposure; CVE-2025-41450 is a documented
public bypass). The rule therefore detects the documented Danfoss bypass attempt,
not an unconfirmed proprietary payload.
ASSUMED: Only cleartext HTTP is visible without TLS decryption; HTTPS-only deployments
need a terminating/decrypting vantage point for this rule to fire.
