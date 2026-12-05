# Mission: nmap vulnerability scan (port scan, version detection, NSE vuln scripts) of a web server, plus normal browsing as benign
- Scope: nmap vulnerability scanning against nginx, for mmt-security rules
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 353 (NSE/sV HTTP probe strings) and 354 (port scan)
- Protocol: TCP 1-1024, HTTP over TCP 80
- Standards: T1595.002 Vulnerability Scanning (attack.mitre.org, fetched 2026-12-05)
- Method: nmap reference guide: -sS, -sV, --script vuln → one scan of the lab victim
- Tool modes: nmap = -sS -sV --script vuln — nmap.org reference guide; -sT connect scan, other NSE categories — not traced: same HTTP probes and same port fan-out
- Traces: attack.pcap — -sS -sV --script vuln: SYNs to 1024 ports, NSE User-Agent requests and /nmaplowercheck (the /nice%20ports -sV probe is sent only when earlier probes do not identify the service); rule 353 fires, rule 354: 20 distinct ports in 5 s; fires
- Traces: benign.pcap — browsing: 11 HTTP requests to port 80 with a Firefox User-Agent; rules 353 and 354 stay silent
- Generator: lab — real nmap against a real web server
- Server/client: nmap 7.93 (Debian 12 package) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- Destination: this directory (writer work dir on the DGX)
- Out of scope: UDP scan, OS detection

## Log
- 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap
