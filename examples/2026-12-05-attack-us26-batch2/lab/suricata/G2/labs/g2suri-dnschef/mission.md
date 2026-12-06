# Mission: dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (udp port 53)
- Standards: T1565.002 Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/)
- Method: tool source and documentation fetched in this run → attack.pcap: dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries)
- Tool modes: dnschef = --fakeip/--fakedomains A spoofing (traced); --fakeipv6/--fakemail/--fakealias/--file — not traced: same DNSHeader and RR() construction (dnschef.py lines 125-189)
- Traces: attack.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Traces: lookalike-dnsmasq.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-dnschef (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack.pcap, benign.pcap, lookalike-dnsmasq.pcap)
