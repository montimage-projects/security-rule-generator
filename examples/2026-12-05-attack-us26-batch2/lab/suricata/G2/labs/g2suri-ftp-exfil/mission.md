# Mission: Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use; traces for suricata-rule-generator test_rule.sh
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: see docker-compose capture filter (tcp)
- Standards: T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/)
- Method: tool source and documentation fetched in this run → attack.pcap: the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz); attack-gpg.pcap: the same after the password-protected compress ability
- Tool modes: Caldera stockpile ability d754878c-17dd-46dc-891c-a993f8a10336 = linux sh (curl -T) — traced; windows psh (FtpWebRequest) — not traced: no Windows/.NET in the lab, same STOR name format
- Traces: attack.pcap — see mechanism.md
- Traces: attack-gpg.pcap — see mechanism.md
- Traces: benign.pcap — see mechanism.md
- Traces: lookalike-archive.pcap — see mechanism.md
- Generator: lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- Server/client: g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-ftp-exfil (named by the writer)
- Out of scope: dataset traffic; any other technique

## Log
- 2026-12-05: initial traces (attack.pcap, attack-gpg.pcap, benign.pcap, lookalike-archive.pcap)
