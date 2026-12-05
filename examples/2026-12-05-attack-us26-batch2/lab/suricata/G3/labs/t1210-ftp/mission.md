# Mission: command markers of the Metasploit FTP remote-code-execution modules (vsftpd 2.3.4 backdoor, ProFTPD 1.3.3c backdoor, ProFTPD mod_copy) against a real FTP server, and a normal FTP session
- Scope: FTP control-channel triggers of Metasploit's unix/ftp RCE exploits, for Suricata rules 1092330, 1092331, 1092332
- Consumer: suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rules 1092330-1092332
- Protocol: FTP over TCP 21
- Standards: T1210 Exploitation of Remote Services (attack.mitre.org); CVE-2011-2523 (vsftpd 2.3.4 backdoor, cve.org); CVE-2015-3306 (ProFTPD mod_copy, cve.org); ProFTPD 1.3.3c backdoor — no CVE (Metasploit module references)
- Method: rapid7/metasploit-framework modules/exploits/unix/ftp/vsftpd_234_backdoor.rb, proftpd_133c_backdoor.rb, proftpd_modcopy_exec.rb → a stdlib ftplib client sends each module's trigger command (inert PHP marker instead of the module's web shell); the server is a current, patched ProFTPD, so nothing is exploited
- Tool modes: Metasploit = vsftpd_234_backdoor, proftpd_133c_backdoor, proftpd_modcopy_exec — module sources; other FTP modules (e.g. Windows FTP server overflows) — not traced: shellcode-carrying overflows, no inert marker
- Traces: attack-vsftpd.pcap — vsftpd_234_backdoor: USER <x>:) ; rule 1092330 fires
- Traces: attack-proftpd.pcap — proftpd_133c_backdoor: HELP ACIDBITCHEZ ; rule 1092331 fires
- Traces: attack-modcopy.pcap — proftpd_modcopy_exec: SITE CPFR /proc/self/cmdline, SITE CPTO /tmp/.<?php ...?> ; rule 1092332 fires
- Traces: benign.pcap: login, LIST, RETR, SITE CHMOD, HELP, HELP SITE; all three rules stay silent
- Generator: lab — a real FTP server answers each command
- Server/client: ProFTPD (debian:12-slim proftpd-core, cyberlab ftp-bruteforce victim image); python:3.12-slim ftplib client
- Destination: labs/t1210-ftp
- Out of scope: the backdoor shells and payloads themselves

## Log
- 2026-12-05: suricata-G3 request → attack-vsftpd.pcap, attack-proftpd.pcap, attack-modcopy.pcap, benign.pcap
