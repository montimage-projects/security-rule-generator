# Brief — review of rule 27

Request as received, relayed by the operator's assistant, no capture attached:

> review for the rules that have lots of alerts in the last few days only

- Rule: rule 27 of the montimage-projects/mmt-security fork, "Probable UDP protocol scan (4 different attempts in a row on different ports)". Origin `fork`, `rules/27.udp_scan.xml` at 1f4a603, the commit the deployment runs. It was the rule with the most alerts since the fork engine went live.
- Complaint type: false positive.
- Field case: on one monitored workstation the rule fires as HIGH, mostly outbound, naming the workstation itself as the scanner of the public address of a peer of its peer-to-peer VPN (Tailscale); a few alerts name a LAN host scanning 255.255.255.255. A second workstation of the same LAN shows the same Tailscale case.
- The deployment already ignores rule 27 for its verdict (an operator decision), but the rule still floods the dashboards and the noisy-rule notices.
- Evidence gathered by the review, not sent with the request: 3 days of rule 27 alerts read from the deployment's Loki (1,583; 728 since the fork engine went live) and a 15-minute capture of the workstation's own UDP traffic.
- Engine of the deployment: mmt-security fork 1.2.22 at 1f4a603, MMT-DPI 1.10.3, mmt-probe 1.6.5. The test bed is that same commit; the deployed rule's `.so` embeds the sha256 of the fetched XML.
