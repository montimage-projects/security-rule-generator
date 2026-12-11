# Mission: SSH sessions for five SSH-carried techniques (scp of a stego JPG, interactive lateral SSH, an added device running an SSH server, firewall changes over SSH twice), plus normal SSH/scp use.
- Scope: issue #91 batch 3 group G4, dataset capture(s) T1001.002, T1021.004, T1200, T1599.001 (SSH1, SSH2); traces for separate Snort 3 / Suricata 7 / MMT-Security rule writers (this lab writes no rule).
- Consumer: calling agent (issue #91 batch-3 rule writers).
- Protocol: SSH-2 over TCP 22 (encrypted after KEX).
- Standards: ATT&CK T1001.002 Steganography (https://attack.mitre.org/techniques/T1001/002/); T1021.004 Remote Services: SSH (https://attack.mitre.org/techniques/T1021/004/); T1200 Hardware Additions (https://attack.mitre.org/techniques/T1200/); T1599.001 Network Address Translation Traversal (https://attack.mitre.org/techniques/T1599/001/). CVE none.
- Method: OpenSSH 9.6p1 client/server with sshpass (throwaway password), steghide 0.5.1 embeds a fake secret in a JPEG before scp; Dropbear 2022.83 stands in for the added device; iptables changes run over ssh (exec, then an interactive PTY). Covenant/PowerShell parts of T1001.002 are not reproduced (only the SSH/scp leg is in the capture).
- Tool modes: ssh-session, scp-stego-jpg, ssh-iptables-1, ssh-iptables-2, ssh-hw-addition, ssh-benign, scp-benign (one trace per mode).
- Tool version: OpenSSH 9.6p1, Dropbear 2022.83, steghide 0.5.1, iptables 1.8.10 (Ubuntu 24.04).
- Era: 2024-01..2026-05 (US26 collection window); Ubuntu 24.04 (noble, 2024-04) packages.
- Traces: ssh-session.pcap — interactive PTY session (id, hostname, uname, ls) as labuser.
- Traces: scp-stego-jpg.pcap — scp of IMG_2041.jpg carrying a steghide-embedded fake secret.
- Traces: ssh-iptables-1.pcap — ssh exec as labadmin: iptables -P FORWARD/OUTPUT ACCEPT, OUTPUT accept, nat MASQUERADE, iptables-save.
- Traces: ssh-iptables-2.pcap — interactive PTY as labadmin: iptables -L, FORWARD accept for the /27, OUTPUT accept 443/4444, iptables-save.
- Traces: ssh-hw-addition.pcap — ssh exec to the added device (Dropbear server banner).
- Traces: ssh-benign.pcap — interactive admin session (uptime, df, ls, cat).
- Traces: scp-benign.pcap — scp of an ordinary JPEG (IMG_2040.jpg) without hidden data.
- Generator: lab (real servers and clients; reimplementations only where the dataset tool is Metasploit, see mechanism.md).
- Server/client: victim built from server-image (ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391); generator built from client-image (same base).
- Stand-ins: 198.51.100.130 = lab server (victim); 198.51.100.140 = client/attacker (generator). RFC 5737 TEST-NET, not IoCs.
- Destination: ~/experiments/attack-us26-b3/labs/G4/attack-us26-b3-g4-ssh; traces copied to ~/experiments/attack-us26-b3/traces/attack-us26-b3-g4-ssh/.
- Out of scope: exploits, shellcode, real malware, real credentials; executables are inert MZ stubs.

## Log
- 2026-12-06: created for issue #91 batch 3 (G4).
