# Mission: Traces of nmap scans from one host against a lab web server (raw SYN port scan, full-connect port scan, OS fingerprint) and of normal HTTP use, for Suricata rules 1094040-1094042 (Infiltration internal scan stage)
- Scope: TCP port scanning and OS fingerprinting by one host (nmap), for Suricata rules; one scanning source against a web server
- Consumer: suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094040, 1094041, 1094042
- Protocol: raw TCP (and ICMP) on the lab network; no application dissector for the scan probes
- Standards: T1046 Network Service Discovery (https://attack.mitre.org/techniques/T1046/, fetched 2026-12-03); CAPEC-287 TCP SYN Scan, CAPEC-301 TCP Connect Scan, CAPEC-300 Port Scanning, CAPEC-312 Active OS Fingerprinting (capec.mitre.org, fetched 2026-12-03); CVE: none — scanning exploits no vulnerability
- Method: nmap -sS (half-open SYN scan), nmap -sT (connect scan) and nmap -O (OS detection probes) against the victim, as the dataset's compromised host scans internal clients; by_src thresholds so one source scanning many ports or hosts is caught
- Tool modes: nmap = -sS raw SYN scan — attack; -sT connect scan — attack-connect; -O OS fingerprint — attack-os; -sU UDP scan — not traced: the dataset describes a TCP portscan and nmap scans
- Traces: attack.pcap — nmap -sS -p 1-1024: ~1024 raw SYNs (window 1024, MSS-only option) to distinct ports, RST/ACK back from closed ports; rules 1094040 (nmap SYN scan) and 1094041 (closed-port RST burst) fire
- Traces: attack-connect.pcap — nmap -sT -p 1-1024: ~1024 full connect attempts; rule 1094041 (RST/ACK burst) fires
- Traces: attack-os.pcap — nmap -O: the T3 OS probe (SYN+FIN+PSH+URG) and other crafted probes; rule 1094042 (nmap OS fingerprint probe) fires
- Traces: benign.pcap — 5 ordinary HTTP GETs to port 80; rules 1094040-1094042 stay silent
- Generator: lab — the rules key on nmap's exact probe flags, window and options and on real RST timing, which a crafted trace cannot prove against the real nmap
- Server/client: victim nginx:1.27-alpine; generator built from alpine:3.20 with the distro nmap (version recorded in the trace provenance)
- Stand-ins: none (the rules key on packet flags and options, not addresses; a horizontal sweep across many clients is detected by the same by_src rules, which the lab exercises against one captured target)
- Destination: ~/experiments/cic-ids2017-rulegen/suricata/repo/labs/internal-scan (named by the requester)
- Out of scope: UDP scan, a captured horizontal sweep across many hosts (capture is on one victim), scans over IPv6

## Log
- 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-connect.pcap, attack-os.pcap, benign.pcap
