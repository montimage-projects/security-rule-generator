# Mission: web content discovery (wordlist scanning) with dirb and gobuster against a web server, plus browsing as benign
- Scope: HTTP wordlist scanning (dirb, gobuster) against nginx, for mmt-security rules
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 355 (404 burst) and 356 (gobuster User-Agent)
- Protocol: HTTP over TCP 80
- Standards: T1595.003 Wordlist Scanning (attack.mitre.org, fetched 2026-12-05)
- Method: T1595.003 names Dirb and GoBuster with wordlists → each tool run once with dirb's small.txt
- Tool modes: dirb = default GET scan — dirb man page; gobuster = dir mode — gobuster README; gobuster dns/vhost/fuzz modes — not traced: not HTTP path scanning; dirb -X extensions — not traced: same request pattern
- Traces: dirb.pcap — dirb default: 959 GETs, almost all 404; rule 355: more than 30 404 in 10 s; fires
- Traces: gobuster.pcap — gobuster dir: 959 GETs with User-Agent gobuster/<version>; rules 355 and 356 fire
- Traces: benign.pcap — browsing: 17 requests, 6 404 answers; rules 355 and 356 stay silent
- Generator: lab — real tools against a real server (404 rate needs real timing)
- Server/client: dirb 2.22 and gobuster (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- Destination: this directory (writer work dir on the DGX)
- Out of scope: HTTPS, recursive scanning

## Log
- 2026-12-05: issue #91 batch 2 → dirb.pcap, gobuster.pcap, benign.pcap
