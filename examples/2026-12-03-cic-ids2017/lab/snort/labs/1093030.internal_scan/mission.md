# Mission: Produce internal port-scan traces from a compromised LAN host (nmap SYN scan, OS detection, version scan with default scripts; Metasploit TCP portscan) and a benign trace of normal client traffic to the same host
- Scope: TCP port scanning between hosts of one LAN, for Snort 3 rules sids 1093030-1093035 (issue #90, CIC-IDS2017 "Infiltration": after compromise the Vista host runs a portscan and nmap scans against all internal clients)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093030-1093035
- Protocol: TCP (and HTTP for NSE)
- Standards: T1046 Network Service Discovery (attack.mitre.org/techniques/T1046/, fetched 2026-12-03); T1018 Remote System Discovery (fetched 2026-12-03); CAPEC-300 Port Scanning (mapped from T1046 by fetch_intel.py --capec, fetched 2026-12-03); no CVE (scanning exploits no vulnerability)
- Tool modes: nmap -sS - traced (attack.pcap); nmap -O - traced (attack.pcap); nmap -sV -sC - traced (attack.pcap); Metasploit auxiliary/scanner/portscan/tcp (connect scan, the "portscan" a Meterpreter operator runs) - traced (attack-connect.pcap); nmap -sT - not traced separately (kernel connects, same wire shape as attack-connect); host discovery across many hosts - not traced (one victim: on one LAN nmap discovers hosts by ARP, which Snort rules do not see)
- Method: nmap sources fetched 2026-12-03 (scan_engine_raw.cc/tcpip.cc raw SYN window 1024; osscan2.cc probe flags/windows: T3 SYN+FIN+URG+PSH window 256, ECN probe SYN+ECE+CWR window 3; nselib/http.lua NSE User-Agent) and the nmap reference guide -> the real nmap 7.9x from Alpine and the real Metasploit 6.5.13 portscan module, T4 timing, ports 1-1024
- Traces: attack.pcap - nmap SYN scan of 1-1024 (window-1024 SYNs, RST/ACK seq 0 from closed ports), nmap OS detection (T1-T7 and ECN probes), nmap -sV -sC on 80/8080 (NSE User-Agent)
- Traces: attack-connect.pcap - Metasploit auxiliary/scanner/portscan/tcp over 1-1024 with 10 threads: kernel SYNs, full connects to open ports
- Traces: benign.pcap - five browser-like page loads with 6 parallel connections each, three retries to a closed port, 40 API calls in 10 s; at most 100 SYN in any 5 s
- Generator: lab - rates, windows and probe flags come from the real tools
- Server/client: victim built from python:3.12-slim sha256:5e2bdb1b0d54 (http.server on 80 and 8080); generator built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 + Alpine nmap, nmap-scripts
- Destination: labs/1093030.internal_scan in the scratch rules repo; traces copied to examples/2026-12-03-cic-ids2017/lab/snort/
- Out of scope: UDP scans, ARP discovery, scans slower than T3

## Log
- 2026-12-03: snort-rule-generator issue #90 Infiltration (internal scan stage) -> attack.pcap, attack-connect.pcap, benign.pcap
