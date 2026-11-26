# Research — T1110.001 FTP password guessing

## Attack facts (fetch_intel.py T1110.001, source https://attack.mitre.org/techniques/T1110/001/)
> ## Brute Force: Password Guessing, Sub-technique T1110.001 - Enterprise | MITRE ATT&CK®
> Source: https://attack.mitre.org/techniques/T1110/001/
> 
> **Description:** Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to systematically guess the password using a repetitive or iterative mechanism. An adversary may guess login credentials without prior knowledge of system or environment passwords during an operation by using a list of common passwords. Password guessing may or may not take into account the target's policies on password complexity or use policies that may lock accounts out after a number of failed attempts. Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies. [1] Typically, management services over commonly used ports are used when guessing passwords. Commonly targeted services include the following: SSH (22/TCP) Telnet (23/TCP) FTP (21/TCP) NetBIOS / SMB / Samba (139/TCP & 445/TCP) LDAP (389/TCP) Kerberos (88/TCP) RDP / Terminal Services (3389/TCP) HTTP/HTTP Management Services (80/TCP & 443/TCP) MSSQL (1433/TCP) Oracle (1521/TCP) MySQL (3306/TCP) VNC (5900/TCP) SNMP (161/UDP and 162/TCP/UDP) In addition to management services, adversaries may "target single sign-on (SSO) and cloud-based applications utilizing federated authentication protocols," as well as externally facing email applications, such as Office 365. [2] Further, adversaries may abuse network device interfaces (such as wlanAPI ) to brute force accessible wifi-router(s) via wireless authentication protocols. [3] In default environments, LDAP and Kerberos connection attempts are less likely to trigger events over SMB, which creates Windows "logon failure" event ID 4625.
> 
> **Detection notes (from source):** Strategy ID Name Analytic ID Analytic Description DET0551 Password Guessing via Multi-Source Authentication Failure Correlation AN1521 Series of authentication failures (Event ID 4625) targeting the same or similar user accounts over time from one or more remote IPs AN1522 Repeated failed SSH login attempts followed by a possible success from the same remote host AN1523 Series of failed logins from loginwindow or sshd with repeated usernames or password prompts AN1524 Multiple failed sign-in attempts from external sources across many users followed by success from the same IP AN1525 Login attempt failures over SNMP, Telnet, or SSH interface, often reflected in logs or syslog events AN1526 Password guessing attempts against web-based apps (e.g., Dropbox, Google Workspace) reflected in API or sign-in logs

FTP (21/TCP) is named in the technique's list of commonly targeted services; P.A.S. Webshell (S0598) brute-forces FTP (https://www.cert.ssi.gouv.fr/uploads/CERTFR-2021-CTI-005.pdf).

## Indicators (network-observable)
| # | Indicator | Source |
|---|---|---|
| 1 | Protocol FTP control channel, TCP/21, cleartext (USER/PASS) | ATT&CK T1110.001 (FTP 21/TCP) |
| 2 | Server reply `530 Not logged in.` to a PASS (or USER) command = failed login | RFC 959 §5.4 (https://www.rfc-editor.org/rfc/rfc959.txt, lines "PASS ... 530", "530 Not logged in.") |
| 3 | Count: many 530 replies from one server to one client | ATT&CK description "numerous authentication failures"; threshold ASSUMED >=5 |
| 4 | Window: short (ASSUMED 60 s) ; real servers pause after each failed login | brief (assumption), lab-traffic.md |
| 5 | Direction: replies server->client; the client (ip.dst of the reply) is the attacker | RFC 959 |
Not detectable on the wire: account lockout events, auth logs, FTPS/TLS-protected sessions.

## Variants
- V1: sequential single-connection guessing (many USER/PASS in one control connection, hydra/medusa style) — in scope.
- V2: one connection per attempt (new TCP session per try) — same client/server pair, different ports — covered by keying on ip.src/ip.dst only, not ports.
- Out of scope: password spraying across servers (T1110.003), FTPS.

## Existing rules
- rules/48.FTP_bounce_scan.xml (property 48, ATTACK): ftp.packet_request 'PORT' with differing parameters; match basis: keyword only (ftp protocol) — related, not compared (different indicator).
- rules/1.ssh.xml (property 1): SYN-count brute force on port 22; pattern source only; related, not compared.
- rules/33.trojan.http.uri.xml: contains "/download/ftp/..." URI string; keyword only; unrelated.
- No rule uses ftp.packet_response_code / ftp.last_response_code (grep -l over rules/*.xml: none).
- Other engines: none consulted (no ruleset supplied); ET Open public index not read.

## External traces
- Repo: check/pcap and test/pcap searched with `tshark -Y tcp.port==21` per file: no FTP traffic. None found — searched: check/pcap, test/pcap.
- Public: Wireshark SampleCaptures (https://wiki.wireshark.org/SampleCaptures) lists FTPv6-1.cap / FTPv6-2.cap (benign FTP over IPv6, not brute force) — not downloaded (IPv6; no attack); NETRESEC list searched for ftp: only anonymous LBNL FTP captures (benign, large). No public FTP brute-force pcap identified. None found — searched: Wireshark SampleCaptures, NETRESEC PcapFiles for "ftp".

## Evidence plan
- Cyberlab mission check/lab/230.ftp_bruteforce/: attack.pcap (cyberlab template ftp-bruteforce, real FTP server, >=5 `530` replies; lab capture required because the rule depends on count/window) + benign.pcap (one successful 230 login, 530 max 0). Provenance to be recorded from out/*.provenance.json.
- Benign false-positive check: lab benign.pcap (same FTP server), plus a mixed-case: benign with 1-2 failed logins (below threshold) if cyberlab can produce it.

## Re-check after the rule was written (Step 6)
`grep -l 'ftp.packet_response_code\|meta.utime' rules/*.xml`: rules 220, 95, 96 use meta.utime only (association flood, 5G DoS, HTTP/2 DoS) — related, not compared (different protocol and indicator). `grep -l 530 rules/*.xml`: none. No existing rule detects FTP 530 bursts.
Closest existing FTP rule: 48 (FTP bounce scan, `ftp.packet_request` PORT): compared on the 4 lab traces — 0 alerts on both attack traces, 0 on benign (different attack, expected). See $WORK/compare/existing-48.txt.
