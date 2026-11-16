# Research: FTP Brute Force Detection

## Attack Description
FTP brute force attacks involve repeated failed authentication attempts (530 "Login incorrect" responses) from a single source IP to an FTP server within a short time window. Attackers cycle through common passwords or wordlist entries.

## Network-Observable Indicators

| # | Indicator | Protocol/Field | Value/Pattern | Source |
|---|-----------|---------------|---------------|--------|
| 1 | FTP authentication failure | `ftp.packet_response_code` | == 530 | Lab capture, RFC 959 |
| 2 | Repeated login attempts | `ftp.user_name` | Same username across multiple sessions | Lab capture |
| 3 | USER command pattern | `ftp.packet_request` | == "USER" | Lab capture |
| 4 | Session count threshold | `ftp.packet_count` | ≥ 5 sessions within time window | Lab capture |
| 5 | Time window | `ftp.first_packet_time` / `ftp.last_packet_time` | ≤ 60 seconds between first and last 530 | Lab capture |
| 6 | Source IP consistency | `ip.src` | Same source IP for all attempts | Lab capture |

## Attack Variants
- **Single username, many passwords**: Most common. One `USER` command followed by multiple `PASS` commands with different passwords.
- **Multiple usernames, few passwords each**: Less common but possible.
- **Distributed**: Multiple source IPs (not detectable by single-IP rule).

## Evidence PCAP
- **Lab-generated**: `check/lab/49.ftp_brute_force/out/attack.pcap` — 225 packets, 15 failed logins (530 responses) from vsftpd server.
- **Benign PCAP**: `check/lab/49.ftp_brute_force/out/benign.pcap` — 23 packets, single successful login.

## DPI Feasibility
All required attributes are SUPPORTED by MMT-DPI v1.10.1:
- `ftp.packet_response_code` — 45 packets extracted (220 + 530 codes)
- `ftp.user_name` — 60 packets extracted
- `ftp.packet_request` — 30 packets extracted
- `ftp.packet_count` — 75 packets extracted
- `ftp.first_packet_time` / `ftp.last_packet_time` — 75 packets extracted
