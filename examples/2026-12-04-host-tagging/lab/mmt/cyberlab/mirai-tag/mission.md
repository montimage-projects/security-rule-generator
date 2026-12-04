# Mission: a Mirai-infected host that scans, brute-forces and later logs in again, beside a bystander that must stay untagged

- Scope: Mirai scanner SYNs, telnet password guessing and a later ordinary login from one infected lab host, against a lab telnet server, while a second lab host logs in normally for the whole run; for security-rule-generator's host-tagging rules (#96)
- Consumer: `montimage-projects/security-rule-generator` #96 host-tagging rules: MMT `examples/2026-12-04-host-tagging/mmt-rules/302.ip_tag_mirai_scan.xml` and Suricata sids 1095001-1095003, where a scanner-SYN detector tags the scanning host by IP and a follow-up rule alerts on the host's later packets until the tag expires
- Protocol: Telnet over TCP 23; scanner probes over TCP 23 and 2323; ARP on the lab network
- Standards: CWE-307 Improper Restriction of Excessive Authentication Attempts (chosen by description); CAPEC-49 Password Brute Forcing (chosen by description); ATT&CK T1110.001 Password Guessing (chosen by description); ATT&CK T1046 Network Service Discovery (chosen by description)
- Method: a copy of the cyberlab `mirai-telnet` lab whose unchanged `mirai_reimpl.py` reimplements only the wire behaviour jgamblin/Mirai-Source-Code `mirai/bot/scanner.c` documents (SYNs to 23 with every tenth to 2323, `tcph->seq = iph->daddr`, the public credential table); `host_run.sh` chains its modes on one host (scan, brute force, a quiet tail, an ordinary login), and a bystander runs its benign mode in a loop; it never builds or runs Mirai's bot, loader, killer or C2
- Traces: attack.pcap — the bystander's ordinary logins before and after the attack; from the infected host 26 scanner SYNs to the victim whose sequence number equals the destination address, failed public-table telnet logins followed by admin/admin, then after a quiet gap of at least 5 s one more ordinary login
- Traces: benign.pcap — the same two hosts with ordinary admin telnet logins and the same gap, no scan, no failed login
- Generator: lab — timing, ARP and real telnet server responses are needed; the scanner behaviour is a reimplementation of the cited source rather than the bot itself
- Server/client: BusyBox telnetd on pinned Alpine 3.20 (victim); Python 3.12 standard-library client and raw-IP probe generator (infected host and bystander)
- Stand-ins: the 198.51.100.224/27 TEST-NET subnet stands for the arbitrary public Internet range Mirai would scan; the bystander sits at 198.51.100.253, outside the 24 unheld addresses the scan probes
- Destination: examples/2026-12-04-host-tagging/lab/mmt/cyberlab/mirai-tag
- Out of scope: Mirai's bot binary, attack modules, killer, loader, C2, shell commands after login, credential theft, persistence and any target outside the lab subnet

## Log
- 2026-12-04: attack and benign traces for security-rule-generator #96, copied from mirai-telnet (montimage-projects/cyberlab#38)
