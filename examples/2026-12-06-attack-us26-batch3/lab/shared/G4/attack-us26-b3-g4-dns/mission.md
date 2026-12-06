# Mission: Fast-flux DNS for a C2 name (low TTL, rotating A set) from a real BIND 9 server, plus normal lookups with normal TTLs.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1568.001-Dynamic_Resolution-DNS; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: DNS over UDP 53.
- Standards: ATT&CK T1568.001 Dynamic Resolution: Fast Flux DNS (https://attack.mitre.org/techniques/T1568/001/). CVE none.
- Method: BIND 9 authoritative for flux.invalid; the server replaces the 5-address A set of www.flux.invalid every 2 s by local dynamic update (TTL 30); dig queries once a second. The Metasploit C2 session that would follow is not produced (the answers are TEST-NET-3 documentation addresses no lab host holds).
- Tool modes: dns-fastflux, dns-benign (one trace per mode).
- Tool version: BIND 9.18 (Ubuntu 24.04 bind9), dig.
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: dns-fastflux.pcap — 15 A queries for www.flux.invalid, each answer 5 A records TTL 30, the set rotating every 2 s.
- Traces: dns-benign.pcap — 5 rounds of www.corp.invalid A (TTL 3600), corp.invalid MX, intranet.corp.invalid A (TTL 86400).
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-dns; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-dns/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
