# Mission: Plaintext file exfiltration to TCP 8080 with netcat, plus normal HTTP on the same port.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1011-Exfiltration_Over_Other_Network_Medium-TCP; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: TCP 8080 (raw stream / HTTP).
- Standards: ATT&CK T1011 Exfiltration Over Other Network Medium (https://attack.mitre.org/techniques/T1011/); the wire behaviour (raw TCP to 8080) is also T1048.003 / T1571. CVE none.
- Method: nc -l -p 8080 on the receiving host, nc -N host 8080 < file on the sender (dataset row: "Exfiltrate a plaintext file ... TCP port 8080 using Netcat").
- Tool modes: nc-exfil, http-8080 (one trace per mode).
- Tool version: netcat-openbsd 1.226 (Ubuntu 24.04).
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: nc-exfil.pcap — netcat sends a 41-line fake plaintext file (CONFIDENTIAL header, fake employee rows) to TCP 8080, no application framing.
- Traces: http-8080.pcap — three HTTP GETs to a Python http.server on TCP 8080.
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-ncexfil; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-ncexfil/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
