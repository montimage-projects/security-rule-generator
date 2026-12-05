# Mission: knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (tcp)
- Standards: T1205.001 Port Knocking (attack.mitre.org/techniques/T1205/001/)
- Method: tool source and documentation fetched in this run → attack.pcap: knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000; attack-delay.pcap: knock -d 1000
- Tool modes: knock = TCP knocks (default), -u UDP — not traced: the shipped knockd.conf uses tcpflags=syn; knock -d delay
- Traces: attack.pcap — see mechanism.md
- Traces: attack-delay.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-knock (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack.pcap, attack-delay.pcap, benign.pcap)
