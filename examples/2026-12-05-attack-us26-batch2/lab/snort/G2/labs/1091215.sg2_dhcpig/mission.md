# Mission: DHCP pool starvation with DHCPig (attack) vs three ordinary DHCP clients (benign) against a dnsmasq DHCP server, for a Snort 3 rule
- Scope: DHCP starvation / rogue-DHCP preparation (T1557.003); dnsmasq DHCP server
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: DHCPv4 over UDP 67/68 (broadcast)
- Standards: T1557.003 Adversary-in-the-Middle: DHCP Spoofing (attack.mitre.org/techniques/T1557/003/, fetched 2026-12-05)
- Method: ATT&CK T1557.003 (exhaust the legitimate server, then answer as a rogue server) + DHCPig README → dhcpig 2.7.3 exhaust against a 40-address dnsmasq pool
- Tool modes: DHCPig = exhaust (DISCOVER/REQUEST flood, spoofed MACs) — dhcpig --help; release / ARP eviction — not traced (--no-evict; release needs neighbours); rogue DHCP server ("servidor DHCP") — not traced: detection needs the legitimate server baseline (Snort GAP)
- Traces: attack.pcap — dhcpig exhaust: DISCOVERs from spoofed DE:AD:xx MACs (2.7.3 stops early: its starvation check reports not attained in this lab); rule 1091215 fires
- Traces: benign.pcap — 3 clients DORA 1.5 s apart (scapy RFC 2131 emulator); rule 1091215 stays silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: rogue DHCP OFFER detection, DHCPv6

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
