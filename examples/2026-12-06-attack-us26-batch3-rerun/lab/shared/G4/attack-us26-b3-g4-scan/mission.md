# Mission: Real nmap 7.94SVN host and port discovery against a Linux host running real services, plus normal client use of the same host.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1018-Remote_System_Discovery-TCP; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: ARP, TCP (21/22/53/80/8080 open).
- Standards: ATT&CK T1018 Remote System Discovery (https://attack.mitre.org/techniques/T1018/); T1046 Network Service Discovery is the closer catalogue entry for the port scan (https://attack.mitre.org/techniques/T1046/). CVE none. CAPEC-300 Port Scanning (not checked).
- Method: nmap -sn ARP sweep of the lab /27, and nmap -sS -sV --version-light --top-ports 100 against the server (the dataset row: "Service and port discovery", tool nmap).
- Tool modes: nmap-sweep, nmap-scan, scan-benign (one trace per mode).
- Tool version: nmap 7.94SVN (Ubuntu 24.04 package, 2023-2024 era).
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: nmap-sweep.pcap — nmap -n -sn 198.51.100.128/27: ARP who-has for every address of the /27, one reply from the server.
- Traces: nmap-scan.pcap — nmap -n -Pn -sS -sV --version-light --top-ports 100: SYN to ~100 ports, RST/ACK from closed ports, SYN/ACK from 21/22/53/80/8080, then -sV service probes.
- Traces: scan-benign.pcap — three HTTP GETs on 80, one DNS lookup, one GET on 8080: normal use of the same host.
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-scan; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-scan/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
