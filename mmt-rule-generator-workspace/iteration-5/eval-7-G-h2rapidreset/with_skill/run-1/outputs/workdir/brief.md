# MMT Rule Generator Brief — CVE-2023-44487

## Input
- **ID:** CVE-2023-44487
- **Attack:** HTTP/2 Rapid Reset — client opens many HTTP/2 streams and cancels each with RST_STREAM immediately

## Decisions

| Decision | Value | Reason |
|----------|-------|--------|
| Variant to detect | RST_STREAM flood / rapid stream creation+reset | Core attack pattern |
| Protocol/Port | HTTP/2 (h2), typically port 443 (TLS) or 80 (clear) | Per CVE |
| Rule intent | ATTACK — match the attack pattern | Per CVE description |
| Thresholds | ASSUMED: >5 RST_STREAM within 10-second window | To distinguish from normal rapid retries |
| PR | no | Unattended run; no human to approve |
| Issue | no | Unattended run; no human to file |

## Unanswered (ASSUMED)
- Threshold: >5 RST_STREAM events within a 10-second window per source
- Rule type: ATTACK (match attack traffic)
- Evidence: No pcap in repo → will generate lab traffic via Docker
- Benign traffic: Normal HTTP/2 traffic for comparison
