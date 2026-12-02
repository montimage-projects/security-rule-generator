# Mission: real nmap -O OS-detection probes against one web server, and plain HTTP traffic to the same server, for MMT rule 254
- Scope: nmap OS detection (TCP/UDP/ICMP probes of nmap -O) against an nginx victim, for an mmt-security rule
- Consumer: mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 254, probe_attrs.sh on tcp.flags tcp.window
- Protocol: TCP (ports 22, 80, 443, 8080), UDP and ICMP probes from nmap -O
- Traces: attack.pcap — nmap -O probes: T3 (SYN+FIN+PSH+URG, win 256), T5 (SYN win 31337), T7 (FIN+PSH+URG, win 65535), ECN (SYN+ECE+CWR, win 3), U1; rule 254: 2 different OS probes same src to dst within 5 s; fires
- Traces: benign.pcap — 5 HTTP GETs to the same server; rule 254 stays silent
- Generator: lab — the rule keys on the exact probe set a real nmap emits; crafting it from the documentation could be wrong
- Server/client: nginx:1.27-alpine victim; alpine:3.20 + apk nmap generator
- Destination: ~/experiments/kitsune/lab-mmt/cyberlab/254.nmap_os_scan (named by the requester); pcaps copied to lab/mmt/ of the example bundle
- Out of scope: nmap port-scan variants other than the scan -O runs on the listed ports

## Log
- 2026-12-02: Kitsune OS Scan rule 254 needs nmap -O traces → attack.pcap, benign.pcap

