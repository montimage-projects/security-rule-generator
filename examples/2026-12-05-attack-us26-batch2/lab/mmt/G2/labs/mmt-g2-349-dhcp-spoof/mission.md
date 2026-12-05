# Mission: DHCP spoofing: pool starvation with DHCPig, then a rogue DHCP server answering new clients, plus normal DHCP as benign
- Scope: DHCPv4 starvation (DHCPig) and rogue-server answers against dnsmasq, for mmt-security rules
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 349 (starvation) and 350 (second DHCP server)
- Protocol: DHCPv4 over UDP 67/68
- Standards: T1557.003 DHCP Spoofing (attack.mitre.org, fetched 2026-12-05); CAPEC-697 DHCP Spoofing (capec.mitre.org)
- Method: T1557.003 (rogue DHCP server after the legitimate one is exhausted) and DHCPig pig.py (DISCOVER with random chaddr until the pool is empty) → pig.py, then a scapy rogue server
- Tool modes: DHCPig = default DHCPv4 exhaustion — pig.py usage; -r neighbors release, -g gratuitous ARP, -6 DHCPv6 — not traced: optional extras, the exhaustion step is the same; rogue server = OFFER/ACK with attacker router/DNS — T1557.003 description
- Traces: starvation.pcap — DHCPig default: DISCOVERs from 20+ random MACs in 10 s; rule 349: 20 distinct client MACs in DISCOVERs within 10 s; fires
- Traces: rogue.pcap — DHCPig 20 s then two rogue OFFER/ACK from 192.0.2.67; rule 350: OFFER/ACK from a second server id within 300 s; fires (rule 349 fires too)
- Traces: benign.pcap — three DORA exchanges with the one server; rules 349 and 350 stay silent
- Generator: lab — real DHCPig against real dnsmasq; the rogue server and the benign clients are scapy emulators on the same wire
- Server/client: DHCPig ca83d8b (legacy pig.py) with scapy 2.5.0 on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dnsmasq 2.89 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- Destination: this directory (writer work dir on the DGX)
- Out of scope: DHCPv6, relayed DHCP

## Log
- 2026-12-05: issue #91 batch 2 → starvation.pcap, rogue.pcap, benign.pcap
