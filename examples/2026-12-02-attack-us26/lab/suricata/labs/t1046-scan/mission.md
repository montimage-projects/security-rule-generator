# Mission: Traces of nmap network service discovery (raw SYN scan and connect scan) against one server, plus ordinary HTTP clients, for Suricata rules 1092001 and 1092002
- Scope: TCP port scanning (nmap -sS / -sT) against an nginx server, for Suricata scan rules
- Consumer: suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- Protocol: TCP, ports 1-1024 and nmap top-1000; HTTP over TCP 80 for the benign client
- Standards: T1046 Network Service Discovery (https://attack.mitre.org/techniques/T1046/, fetched 2026-12-02); CAPEC-300 Port Scanning (https://capec.mitre.org/data/definitions/300.html, mapped to T1046 in the MITRE CAPEC STIX bundle)
- Method: nmap source: tcpip.cc build_tcp_raw (window 1024 when none given), nmap.h TCP_SYN_PROBE_OPTIONS (MSS 1460 only) and scan_engine_raw.cc (SYN probes carry those options) → the lab runs the real nmap binary with -sS and -sT
- Traces: attack.pcap — nmap -sS of the top 1000 ports: about 1000 raw SYN probes (window 1024, MSS-only option), RST/ACK from closed ports; rule 1092001 (>=10 nmap raw SYNs in 5 s by_src) fires; rule 1092002 (>=20 RST/ACK in 5 s to one host) fires
- Traces: attack-connect.pcap — nmap -sT of ports 1-1024: kernel SYNs, 1000+ RST/ACK; rule 1092001 stays silent; rule 1092002 fires
- Traces: benign.pcap — 20 HTTP GETs and 2 refused connections to a closed port; rules 1092001 and 1092002 stay silent
- Generator: lab — rate rules (detection_filter) need real timing from the real nmap binary
- Server/client: victim nginx:1.27-alpine; generator alpine:3.20 + apk nmap, curl (built from generator-image/)
- Destination: ~/experiments/attack-us26-rulegen/suricata/repo/labs/t1046-scan (named by the requester)
- Out of scope: UDP scans, OS detection, version probes, host discovery sweeps over many addresses

## Log
- 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-connect.pcap, benign.pcap
