# Mission: Caldera "Exfil Compressed Archive to FTP Server" (attack) vs ordinary FTP uploads and downloads (benign), for a Snort 3 rule
- Scope: exfiltration of a staged archive over cleartext FTP (T1048.003) as Caldera stockpile does it; pyftpdlib server
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- Protocol: FTP over TCP 21 (passive data)
- Standards: T1048.003 Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/, fetched 2026-12-05)
- Method: Caldera stockpile abilities 300157e5 "Compress staged directory" and d754878c "Exfil Compressed Archive to FTP Server" (github.com/mitre/stockpile, linux sh commands) → the same shell commands (curl -T) with the facts filled in; the Caldera server and agent are not run (source-faithful emulator)
- Tool modes: Caldera = linux sh (curl -T) — stockpile d754878c; windows psh (FtpWebRequest, same RemoteName) — not traced: no Windows host; password-protected .gpg/.7z archive (30a8cf10) — not traced: same RemoteName form
- Traces: attack.pcap — 2 agents: STOR <yyyymmddHHMMSS>-exfil-<paw>-staged.tar.gz; rule 1091201 fires
- Traces: benign.pcap — STOR report-q4.txt and backup-20261205.tar.gz, LIST, RETR; rule 1091201 stays silent
- Generator: lab — the real tool runs in a lab container (real stack timing and framing)
- Server/client: snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- Destination: this lab directory (named by the caller); traces consumed in place
- Out of scope: FTPS, Caldera HTTP exfil abilities

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap
