# Mission: command-and-control over DNS with dnscat2 in its two addressing modes, plus ordinary lookups as benign
- Scope: DNS tunnelling with dnscat2 (client and server), for mmt-security rules
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 342 (dnscat. tag) and 343 (hex-label tunnel queries)
- Protocol: DNS over UDP 53
- Standards: T1071.004 Application Layer Protocol: DNS (attack.mitre.org, fetched 2026-12-05)
- Method: dnscat2 doc/protocol.md (hex encoding, tag prefix or domain postfix, TXT/CNAME/MX/A/AAAA) → the real client talks straight to the real server
- Tool modes: dnscat2 = tag mode (no domain, direct to server) — doc/protocol.md; domain mode (authoritative domain) — doc/protocol.md; --dns type= single record type — not traced: same names; tcp/udp-only drivers — not traced: not DNS
- Traces: tag.pcap — tag mode: dnscat.<hex> queries, at least 10 in 10 s; rule 342: first label dnscat; fires
- Traces: domain.pcap — domain mode: <hex>.tunnel.example queries; rule 343: 10 all-hex queries of 24+ chars to one domain in 60 s; fires
- Traces: benign.pcap — 25 ordinary lookups including ip6.arpa, _msdcs GUID and one 32-char hex label; rules 342 and 343 stay silent
- Generator: lab — the real dnscat2 client and server
- Server/client: dnscat2 42f8d78 (server on ruby:3.3, client built on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e); dig (Debian 12)
- Destination: this directory (writer work dir on the DGX)
- Out of scope: recursion through a real resolver hierarchy (the client talks to the server directly; in domain mode a resolver would forward the same names)

## Log
- 2026-12-05: issue #91 batch 2 → tag.pcap, domain.pcap, benign.pcap
