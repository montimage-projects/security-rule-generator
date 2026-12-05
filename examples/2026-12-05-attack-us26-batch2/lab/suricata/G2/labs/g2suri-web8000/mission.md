# Mission: normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (tcp)
- Standards: none — benign look-alike capture for T1205.001 rule 1092209
- Method: tool source and documentation fetched in this run → none (look-alike only)
- Tool modes: curl/python http.server = ordinary web use of ports 8000/9000
- Traces: benign-web.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-web8000 (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (benign-web.pcap)
