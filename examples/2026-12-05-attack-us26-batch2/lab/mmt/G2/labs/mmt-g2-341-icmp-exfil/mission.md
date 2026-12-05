# Mission: file exfiltration in ICMP echo data with hping3, plus ordinary pings as benign
- Scope: ICMP echo exfiltration (hping3) against a Linux host, for an mmt-security rule
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 341
- Protocol: ICMP echo (IPv4)
- Standards: T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org, fetched 2026-12-05)
- Method: hping3 man page and datafiller.c: -E file fills the data of each packet from the file → hping3 -1 -E file -d 64
- Tool modes: hping3 = -1 -E file -d N (exfil) — datafiller.c; -1 -d N without file (X fill) — datahandler.c; --sign marker — not traced: prefixes the same data; -2 UDP / TCP data — not traced: other protocols
- Traces: attack.pcap — -1 -E file -d 64: 30 echo requests carrying the file; rule 341: echo data not a standard ping fill, first per pair in 10 s; fires
- Traces: attack-xfill.pcap — -1 -d 64 no file: X fill; informational, rule 341 stays silent (uniform fill)
- Traces: benign.pcap — iputils, BusyBox and Windows-pattern pings; rule 341 stays silent
- Generator: lab — real hping3 and real ping implementations (the Windows pattern is sent with scapy, labelled)
- Server/client: hping3 3.a2.ds2, iputils-ping 20221126, BusyBox 1.35, python3-scapy 2.5 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- Destination: this directory (writer work dir on the DGX)
- Out of scope: ICMP tunnels with replies (ptunnel, icmpsh), IPv6

## Log
- 2026-12-05: issue #91 batch 2 → attack.pcap, attack-xfill.pcap, benign.pcap
