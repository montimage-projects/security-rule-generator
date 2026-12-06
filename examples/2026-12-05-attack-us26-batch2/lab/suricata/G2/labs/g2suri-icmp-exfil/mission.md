# Mission: hping3 -1 -E <file> -d <size> ICMP echo exfiltration vs normal pings, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: hping3 -1 -E <file> -d <size> ICMP echo exfiltration vs normal pings; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (icmp)
- Standards: T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/)
- Method: tool source and documentation fetched in this run → attack-text.pcap: hping3 -1 -E /etc/passwd -d 100 -c 15; attack-binary.pcap: hping3 -1 -E loot.tgz -d 1000 -c 15
- Tool modes: hping3 = -1 (ICMP mode) with -E file -d size (data from file, hping3 datafiller.c) — traced as text and binary file; --sign — not traced: optional
- Traces: attack-text.pcap — see mechanism.md
- Traces: attack-binary.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-icmp-exfil (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack-text.pcap, attack-binary.pcap, benign.pcap)
