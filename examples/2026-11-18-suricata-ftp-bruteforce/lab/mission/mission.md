# Mission: FTP brute force (repeated failed logins) against a real FTP server, with a benign user who mistypes the password twice before logging in, for a Suricata detection_filter rule
- Scope: FTP password brute force against ProFTPD over cleartext FTP, for Suricata rule sid 1000001 (5 failed logins in 60 s)
- Consumer: suricata-rule-generator: test_rule.sh --attack/--benign for rule sid 1000001; suricata.sh probe on app-layer ftp
- Protocol: FTP over TCP 21 (cleartext)
- Traces: attack.pcap — 8 failed logins, at least 5 server replies "530" within seconds
- Traces: benign.pcap — the same server: 2 failed logins ("530", below the threshold) then one successful login ("230")
- Generator: lab — the rule counts failed logins in a time window (detection_filter), so it needs the real server's reply timing
- Server/client: ProFTPD victim built from pinned Debian (cyberlab ftp-bruteforce template), stdlib ftplib client
- Destination: labs/1000001.ftp_bruteforce in the scratch rules repo; traces copied to tests/1000001.ftp_bruteforce/ and the experiment bundle
- Out of scope: FTPS, other brute-force protocols, IDS inside the lab

## Log
- 2026-11-18: suricata-rule-generator e2e and selftest lab → attack.pcap, benign.pcap
