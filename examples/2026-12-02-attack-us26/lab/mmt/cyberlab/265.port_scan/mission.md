# Mission: real nmap port scans (SYN, connect, UDP, version) of one web server, and normal page loads plus UDP queries to the same server, for MMT rules 265 and 266
- Scope: TCP and UDP port scanning by nmap against an nginx victim, for mmt-security scan rules (issue #91, T1046)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 265 and 266, probe_attrs.sh on tcp.flags tcp.dest_port udp.dest_port
- Protocol: TCP (ports 1-1000 and nmap's top 100), UDP (nmap's top 25 UDP ports), HTTP on TCP 80 for the version scan and the benign page loads
- Standards: T1046 Network Service Discovery (attack.mitre.org, fetched 2026-12-02); CAPEC-300 Port Scanning (capec.mitre.org, fetched 2026-12-02); no CVE (a scan exploits nothing)
- Method: nmap reference guide, Port Scanning Techniques (https://nmap.org/book/man-port-scanning-techniques.html) -sS, -sT, -sU, -sV with -T4 → the lab runs the real nmap binary with those options against the victim
- Traces: attack.pcap — nmap -sS -p 1-1000, -sT --top-ports 100, -sU --top-ports 25, -sV -p 80, all from one source to one host; rule 265: 20 distinct TCP ports probed from one source to one host within 5 s, fires; rule 266: 20 distinct UDP ports within 5 s, fires
- Traces: benign.pcap — 5 page loads (1 page + 12 assets over 6 parallel connections, port 80 only) and 40 UDP queries to port 53 from changing source ports; rules 265 and 266 stay silent (one destination port per protocol)
- Generator: lab — the rules count distinct ports in a time window, so they need nmap's real timing and the victim's real RST/ICMP answers
- Server/client: nginx:1.27-alpine victim; alpine:3.20 + apk nmap (7.95) and python3 generator
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/265.port_scan (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: host discovery across many hosts (one victim only: rule 267 is tested on a crafted trace), FIN/XMAS/NULL scans

## Log
- 2026-12-02: issue #91 T1046 scan rules 265/266 need nmap traces → attack.pcap, benign.pcap
