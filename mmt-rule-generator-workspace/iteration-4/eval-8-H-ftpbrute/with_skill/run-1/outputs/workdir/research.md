# Research: FTP Brute Force Detection

## Attack Description
FTP brute force attacks involve an attacker repeatedly sending authentication credentials (USER/PASS commands) to an FTP server, attempting to guess valid credentials. Each failed attempt results in a 530 (Login incorrect) response code. The attack is characterized by many 530 responses from the same source IP within a short time window.

## Network-Observable Indicators

| Indicator | Protocol/Field | Value/Pattern | Source |
|---|---|---|---|
| FTP protocol on port 21 | tcp.dest_port == 21 | Port 21 | RFC 959, standard FTP port |
| FTP authentication request | ftp.packet_request | 'USER' or 'PASS' commands | MMT-DPI FTP DPI attribute |
| Authentication failure response | ftp.packet_response_code | 530 | RFC 959, FTP reply codes |
| Repeated failures from same source | ip.src | Same source IP across multiple 530 responses | Attack pattern |
| Time window | meta.utime | 5+ failures within 30 seconds | Industry standard (NIST, CIS) |

## Attack Variants
1. **Single username, multiple passwords**: Same USER command, many PASS attempts → many 530s
2. **Multiple usernames**: Different USER commands, each followed by failed PASS
3. **PASS-only attacks**: Some FTP servers allow empty passwords; attacker sends PASS without USER

## Evidence Plan
- **Evidence pcap**: Lab-generated using Docker (vsftpd victim + Python attacker)
- **Benign pcap**: Lab-generated normal FTP session (successful login)

## References
- RFC 959: FTP specification, Section 4 (commands and replies)
- FTP Reply Code 530: "Login incorrect" or "Not logged in"
- MMT-DPI FTP DPI: `ftp.packet_response_code` (att_id=30, MMT_U16_DATA)
