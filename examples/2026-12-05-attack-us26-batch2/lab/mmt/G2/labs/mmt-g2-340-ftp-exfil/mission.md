# Mission: FTP exfiltration of a compressed archive as Caldera's stockpile ability d754878c does it, plus ordinary FTP uploads as benign
- Scope: FTP upload exfiltration (Caldera stockpile "Exfil Compressed Archive to FTP Server") against ProFTPD, for an mmt-security rule
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 340, probe_attrs.sh on ftp.packet_request, ftp.packet_request_parameter
- Protocol: FTP over TCP 21 (passive data 30000-30010)
- Standards: T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org, fetched 2026-12-05)
- Method: mitre/stockpile data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml, linux sh command → run verbatim with curl
- Tool modes: Caldera ability d754878c = linux/sh (curl -T) — stockpile yml; windows/psh (FtpWebRequest UploadFile) — not traced: no Windows in the lab; the STOR line it sends has the same remote-name pattern
- Traces: attack.pcap — linux/sh: two STOR <yyyymmddHHMMSS>-exfil-<paw>-staged.tar.gz uploads, 226 replies; rule 340: STOR argument holds -exfil-; fires
- Traces: benign.pcap — ordinary use: LIST, RETR, two STOR of normal names; rule 340 stays silent
- Generator: lab — real curl and a real FTP server
- Server/client: ProFTPD (debian 12 package) built from debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; curl (debian 12 package) on the same base
- Destination: this directory (writer work dir on the DGX)
- Out of scope: FTPS, the Windows executor

## Log
- 2026-12-05: issue #91 batch 2, rule 340 → attack.pcap, benign.pcap
