# Mission: Produce verified FTP password-guessing traces (attack and benign) against a real FTP server, for mmt-security rule 230
- Scope: FTP brute force (ATT&CK T1110.001) against a real FTP server (ProFTPD), cleartext on TCP 21, for an mmt-security rule
- Consumer: mmt-rule-generator: test_rule.sh --attack/--benign for rule 230, probe_attrs.sh on ftp.packet_response_code ip.src ip.dst
- Protocol: FTP over TCP 21 (cleartext, not FTPS)
- Traces: attack.pcap — 8 failed logins as one account, each on its own TCP connection, each answered by 530, all inside 60 s; no 230; rule 230 (>=5 x 530 from the same server to the same client within 60 s): fires
- Traces: attack-session.pcap — failed logins sent several per control connection (3 passwords per connection, 3 connections, 530 after each), all inside 60 s; no 230; rule 230: fires
- Traces: benign.pcap — one successful login (230), a listing and QUIT; no 530; rule 230: stays silent
- Traces: benign-typo.pcap — one mistyped password (one 530) then a successful login (230) in the same session; at most 2 x 530 in any 60 s; rule 230: stays silent
- Generator: lab — the rule depends on a count in a time window; a real server (ProFTPD) adds the failed-login delay and real framing
- Server/client: ProFTPD built from pinned Debian (victim-image/), Python 3.12 stdlib ftplib client (python:3.12-slim)
- Destination: check/lab/230.ftp_bruteforce (named by the calling skill); traces are copied to check/pcap/ by the caller
- Out of scope: FTPS, password spraying across servers, anonymous login, active/passive data transfers beyond one listing

## Log
- 2026-11-26: rule 230 evidence requested by mmt-rule-generator → attack, attack-session, benign, benign-typo
