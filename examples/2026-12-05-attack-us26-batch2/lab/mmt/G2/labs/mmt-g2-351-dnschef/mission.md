# Mission: spoofed DNS answers from dnschef redirecting a victim's lookups to a malicious IP, plus the same lookups answered normally
- Scope: DNS response spoofing with dnschef (rogue resolver) vs dnsmasq, for an mmt-security rule
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 351
- Protocol: DNS over UDP 53
- Standards: T1565.002 Transmitted Data Manipulation (attack.mitre.org, fetched 2026-12-05)
- Method: dnschef README/source: --fakeip with --fakedomains cooks A answers → dnschef at a pinned commit answers the victim
- Tool modes: dnschef = --fakeip/--fakedomains A spoofing — dnschef.py argparse; --fakeipv6, --fakemail, --fakealias, --fakens — not traced: same response builder (aa=1, ra=1, RR without ttl), other record types; --tcp — not traced: UDP is the named protocol
- Traces: attack.pcap — --fakeip: 12 A answers with 192.0.2.66, AA=1, TTL 0, no additional records; rule 351: AA response, first answer TTL 0, no authority and no additional records; fires
- Traces: benign.pcap — dnsmasq authoritative, TTL 3600, same queries; rule 351 stays silent
- Traces: lookalike.pcap — dnsmasq defaults (local-ttl 0), same queries; informational: rule 351 is expected to fire unless the EDNS check separates it
- Generator: lab — real dnschef and dnsmasq answering real dig queries
- Server/client: dnschef a395411 with dnslib 0.9.25 and dnsmasq 2.89 (Debian 12) on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dig (bind9-dnsutils, Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- Destination: this directory (writer work dir on the DGX)
- Out of scope: ARP or DHCP redirection of the victim to the rogue resolver, DNS over TCP

## Log
- 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap, lookalike.pcap
