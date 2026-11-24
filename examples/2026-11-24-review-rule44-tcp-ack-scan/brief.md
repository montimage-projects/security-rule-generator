# Brief — review of rule 44

Request as received, one sentence, no evidence attached:

> review and fix the rule 44, there are so many false positive on long-lived HTTPS streams

- Rule: upstream mmt-security rule 44, `rules/44.TCP_ACK_scan.xml`, "Probable TCP ACK/Window scan (4 different attempts in a row on different ports)".
- Complaint type: false positive.
- Field case behind it (issue #48): the alert names the server's packets of HTTPS streams that the monitored machine opened itself, when the probe never saw the handshake. Hundreds of alerts a day.
- No capture, no alert sample, no engine version came with the request. The review finds its own traces.
