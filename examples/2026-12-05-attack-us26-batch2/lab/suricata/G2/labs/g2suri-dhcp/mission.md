# Mission: DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (udp port 67 or udp port 68 or arp or icmp)
- Standards: T1557.003 DHCP Spoofing (attack.mitre.org/techniques/T1557/003/)
- Method: tool source and documentation fetched in this run → attack.pcap: pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230)
- Tool modes: DHCPig 1.6 pig.py = DHCPv4 exhaustion (default, traced); -6 DHCPv6, -r release, -g garp, -n arp scan — not traced: optional neighbour attacks
- Traces: attack.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-dhcp (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack.pcap, benign.pcap)
