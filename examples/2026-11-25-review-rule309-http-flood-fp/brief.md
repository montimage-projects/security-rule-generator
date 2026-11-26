# Brief — review of rule 309

Request as received, relayed by the operator's assistant, no capture attached:

> review for the rules that have lots of alerts in the last few days only

- Rule: vendored rule 309, "TII-SSRC-23 HTTP request flood (rate limit reached)". Origin `generated`: rule 234 of this repository's `examples/2026-11-19-tii-ssrc-23/mmt-rules/234.http_request_flood.xml`, renumbered 309 when an mmt-stack deployment vendored it. The vendored copy differs from the example only by its id and a comment naming its source.
- Complaint type: false positive.
- Field case: on two monitored workstations the rule fires as HIGH and outbound. The alerts name a workstation as the source of an HTTP flood against an Ubuntu package mirror (Canonical addresses, or a CDN in front of the mirror), a university mirror, or a Tailscale relay server.
- It had the second most alerts since the fork engine went live: 20 (17 and 3), and 192 over 3 days.
- Evidence gathered by the review, not sent with the request: 3 days of rule 309 alerts and the probe's own session reports read from the deployment's Loki, and two captures of the workstation's own HTTP traffic (15 and 10 minutes).
- Engine of the deployment: mmt-security fork 1.2.22 at 1f4a603, MMT-DPI 1.10.3, mmt-probe 1.6.5. The test bed is that same commit.
