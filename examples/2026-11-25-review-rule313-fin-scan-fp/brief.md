# Brief — review of rule 313

Request as received, one sentence, no capture attached:

> can u use mmt-rule-review skill in security-rule-generator/skills/ to review this rule, seems that we have a lots of false positive?

- Rule: vendored rule 313, "TII-SSRC-23 TCP FIN/Maimon scan (12 distinct ports in 10s)". Origin `generated`: rule 238 of this repository's `examples/2026-11-19-tii-ssrc-23/mmt-rules/238.tcp_fin_scan.xml`, renumbered 313 when an mmt-stack deployment vendored it. The vendored copy differs from the example only by its id and a comment naming its source.
- Complaint type: false positive.
- Field case: on one monitored workstation the rule fires as HIGH and inbound. The alerts name the far end of HTTPS streams the workstation opened itself (a coding-agent CLI's Google Cloud endpoint, other TLS clients, CDNs). The FIN packets are the servers' normal close of those streams, or packets of streams opened before a probe restart.
- Evidence gathered by the review, not sent with the request: 7 days of rule 313 alerts read from the deployment's Loki (44 on the affected host, 5 on a second host), and two short captures of the workstation's own traffic.
- Engine of the deployment: mmt-security fork 1.2.22 at 1f4a603, MMT-DPI 1.10.3, mmt-probe 1.6.5. The test bed is that same commit.
