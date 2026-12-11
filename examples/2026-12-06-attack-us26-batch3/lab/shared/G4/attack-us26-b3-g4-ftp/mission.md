# Mission: Tool transfer over FTP: download of an inert .exe from a Metasploit-style FTP server (C2) and upload/download of an inert .exe between hosts via vsftpd, plus normal FTP file use.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1105-Ingress_Tool_Transfer-FTP, T1570-Lateral_Tool_Transfer-FTP; traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: FTP (TCP 21) + passive data connections.
- Standards: ATT&CK T1105 Ingress Tool Transfer (https://attack.mitre.org/techniques/T1105/); T1570 Lateral Tool Transfer (https://attack.mitre.org/techniques/T1570/). CVE none.
- Method: T1105: tnftp client RETR tool.exe from a reimplementation of Metasploit auxiliary/server/ftp (tag 6.4.0) reply strings. T1570: tnftp STOR/RETR of an inert .exe on a real vsftpd host (the msf FTP server refuses STOR, so lateral transfer uses a real FTP server).
- Tool modes: ftp-c2-download, ftp-lateral-upload, ftp-lateral-download, ftp-benign (one trace per mode).
- Tool version: Metasploit 6.4.0 auxiliary/server/ftp (reimplemented), vsftpd 3.0.5, tnftp 20230507.
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: ftp-c2-download.pcap — tnftp to the Metasploit FTP server reimplementation: "220 FTP Server Ready", "230 Login OK", LIST, RETR tool.exe (inert MZ stub).
- Traces: ftp-lateral-upload.pcap — tnftp STOR lateral_tool.exe (inert MZ stub) to a vsftpd host.
- Traces: ftp-lateral-download.pcap — tnftp RETR tool.exe (inert MZ stub) from a vsftpd host.
- Traces: ftp-benign.pcap — tnftp to vsftpd: LIST, RETR report-2025-q1.txt, STOR notes-upload.txt.
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-ftp; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-ftp/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
