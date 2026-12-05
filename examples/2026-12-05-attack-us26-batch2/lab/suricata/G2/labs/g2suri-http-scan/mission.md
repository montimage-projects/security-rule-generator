# Mission: nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (tcp)
- Standards: T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)
- Method: tool source and documentation fetched in this run → nmap-vuln.pcap: nmap -sV --script vuln -p 22,80; dirb.pcap: dirb small.txt; gobuster.pcap: gobuster dir small.txt
- Tool modes: nmap = -sV --script vuln (nmap.org/book/nse-usage.html, nselib/http.lua USER_AGENT, nmap-service-probes); dirb = default wordlist scan (dirb 2.22 calculanec.c, global.h); gobuster = dir mode (OJ/gobuster libgobuster/helpers.go DefaultUserAgent)
- Traces: nmap-vuln.pcap — see mechanism.md
- Traces: dirb.pcap — see mechanism.md
- Traces: gobuster.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-http-scan (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (nmap-vuln.pcap, dirb.pcap, gobuster.pcap, benign.pcap)
