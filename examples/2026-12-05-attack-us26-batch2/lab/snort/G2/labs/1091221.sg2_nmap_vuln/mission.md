# Mission: nmap vulnerability scan (-sV --script vuln) of an nginx web server (attack) vs browser-like page views (benign), for Snort 3 rules
- Scope: nmap NSE vulnerability scanning (T1595.002) against HTTP; nginx
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: HTTP over TCP 80
- Standards: T1595.002 Active Scanning: Vulnerability Scanning (attack.mitre.org/techniques/T1595/002/, fetched 2026-12-05)
- Method: ATT&CK T1595.002 + nmap book "NSE script categories: vuln" → nmap 7.99 -sV --script vuln -p 80
- Tool modes: nmap = -sV --script vuln (HTTP target) — nmap.org/book/nse-usage.html; -sV only — not traced: no NSE HTTP User-Agent; vuln scripts against non-HTTP services — not traced: lab serves HTTP only
- Traces: attack.pcap — nmap -sV --script vuln: NSE HTTP requests with "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" and /nmaplowercheck probes; rules 1091221 (NSE User-Agent) and 1091222 (nmaplowercheck URI); fire
- Traces: benign.pcap — Firefox-UA page views with two 404s; rules 1091221/1091222 stay silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: TLS (443) scans, scans of non-HTTP services

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
