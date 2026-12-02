# Mission: Produce a network-service-discovery trace (nmap SYN scan, nmap version scan, rsh remote-shell attempts) and a benign trace against one Linux host running a web server and rshd
- Scope: network service discovery and remote-shell (rsh) attempts against one Linux host (HTTP 80 + in.rshd 514), for Snort 3 rules sids 1091001-1091003 (issue #91, T1046)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091001, 1091002, 1091003; snort.sh probe stream_tcp
- Protocol: TCP (all ports 1-1024 probed); HTTP over TCP 80; rsh (BSD rcmd) over TCP 514
- Standards: T1046 Network Service Discovery (attack.mitre.org/techniques/T1046/, fetched 2026-12-02); CAPEC-300 Port Scanning (fetched 2026-12-02); no CVE (scanning exploits no vulnerability)
- Method: nmap reference guide, port scanning techniques (nmap.org/book/man-port-scanning-techniques.html): SYN scan (-sS) of ports 1-1024 and a version scan (-sV) of the open ports; then BSD rsh login attempts as in rshd(8) (FreeBSD manual: privileged source port, NUL-terminated stderr port, local user, remote user, command) with guessed user names, the "remote shell attempts based on reconnaissance" of the task.
- Traces: attack.pcap — about 1000 nmap SYN probes (window 1024, MSS option only) to ports 1-1024, the victim's RST/ACK (seq 0) from each closed port, a version scan of the open ports, then 4 rsh attempts from privileged source ports; rule 1091001 (>30 RST/ACK seq 0 to one host in 3 s) fires; rule 1091002 (>20 SYN window 1024 in 2 s by_src) fires; rule 1091003 (rsh request from a privileged port) fires
- Traces: benign.pcap — 10 HTTP requests from a Linux client at human pace and 3 retries to one closed port 1 s apart; rules 1091001, 1091002 and 1091003 stay silent
- Generator: lab — the rules key on rates (detection_filter) and on the real kernel's RST, and nmap and rsh are runnable
- Server/client: victim built from debian:12-slim (openbsd-inetd + rsh-redone-server for in.rshd, python3 http.server on 80); generator built from debian:12-slim (nmap, rsh-redone-client, python3)
- Destination: labs/1091001.network_service_discovery in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: UDP scans, OS detection, scans through decoys or idle hosts, successful rsh logins

## Log
- 2026-12-02: attack run 1 failed its rsh expectations (debian:12-slim has no /etc/services, so rsh and inetd could not resolve "shell"); netbase added to both images, both traces regenerated.
- 2026-12-02: snort-rule-generator issue #91 T1046 → attack.pcap, benign.pcap
