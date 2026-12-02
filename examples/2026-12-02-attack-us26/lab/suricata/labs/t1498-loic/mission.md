# Mission: Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042
- Scope: LOIC direct network floods (HTTP and TCP modes) against an nginx web server, for Suricata flood rules
- Consumer: suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- Protocol: HTTP over TCP 80; raw TCP payload to port 80 for the TCP mode
- Standards: T1498.001 Network Denial of Service: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02); CAPEC-482 TCP Flood and CAPEC-125 Flooding (mapped to T1498.001 in the CAPEC STIX bundle, pages fetched 2026-12-02)
- Method: LOIC source, NewEraCracker/LOIC master: src/HTTPFlooder.cs, src/Functions.cs (RandomHttpHeader, RandomUserAgent, RandomString), src/XXPFlooder.cs, src/frmMain.cs (default message "U dun goofed"); first commit a4aa2b5 for the legacy request → loic.py sends the same bytes with the same socket pattern (new connection per HTTP request; persistent connection with repeated sends for TCP); departure: Python threads instead of the .NET BackgroundWorker, 10 threads, bounded counts
- Traces: attack-http.pcap — about 600 GET / with only Host, User-Agent (random Firefox), Accept: */*, one connection each; rule 1092040 (>=50 such requests in 5 s by_src) fires
- Traces: attack-http-legacy.pcap — about 300 GET /<random> with only Host and the MSIE 6 User-Agent; rule 1092040 fires
- Traces: attack-tcp.pcap — 10 connections sending "U dun goofed" thousands of times in small segments; rule 1092041 (message) and rule 1092042 (>=300 payload segments under 100 bytes in 2 s by_src) fire
- Traces: attack-tcp-random.pcap — the same with 6 random capitals appended; rules 1092041 and 1092042 fire
- Traces: benign.pcap — 3 browser page loads, 15 curl-like requests one per second, 40 short interactive writes over 12 s, one 200 kB upload; rules 1092040-1092042 stay silent
- Generator: lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- Server/client: victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- Destination: ~/experiments/attack-us26-rulegen/suricata/repo/labs/t1498-loic (named by the requester)
- Out of scope: LOIC UDP mode, ReCoil and slowLOIC modes, multi-attacker DDoS (one generator host), link saturation

## Log
- 2026-12-02: suricata-rule-generator request for issue #91 → attack-http.pcap, attack-http-legacy.pcap, attack-tcp.pcap, attack-tcp-random.pcap, benign.pcap
