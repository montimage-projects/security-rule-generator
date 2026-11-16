# COMPLETE — Rule 230.ftp_bruteforce: FTP Brute Force Authentication Attack

## Result
**COMPLETE** — Rule `rules/230.ftp_bruteforce.xml` compiles, detects attack traffic, and produces zero alerts on benign FTP traffic.

## Evidence

### Compilation
```bash
scripts/test_rule.sh --rule rules/230.ftp_bruteforce.xml --id 230 --attack check/pcap/230.ftp_bruteforce.pcap --benign check/pcap/230.ftp_bruteforce_benign.pcap
```
- **PASS compile** — 230.so built with -Werror
- **PASS lint** — no chained comparisons
- **PASS info** — variables: ftp.packet_response_code (117.30), ip.dst (178.14), ip.src (178.13)

### Attack Detection
```bash
scripts/test_rule.sh --attack check/pcap/230.ftp_bruteforce.pcap
```
- **PASS attack** — 12 alert(s) for rule 230 (need >= 1)
- Attack pcap: 35 packets, 8 failed USER/PASS pairs each generating a 530 response
- Sample alert: `10,0,"",1794834104,230,"detected","attack","FTP brute force authentication attack — multiple failed logins (530 responses) from the same client."`

### Benign Traffic (False Positive Check)
```bash
scripts/test_rule.sh --benign check/pcap/230.ftp_bruteforce_benign.pcap
```
- **PASS benign** — 0 alerts on normal FTP session (USER + 230 Login successful + QUIT)

### Valgrind
- **PASS** — No memory errors detected

### Regression
```bash
scripts/regression.sh
```
- **OK 230.ftp_bruteforce** — check registered, 12 lines for rule 230
- Pre-existing: FAIL 19.SQLI (unrelated, existed before this run)

## Uncertainty

| Item | Status |
|---|---|
| FTP brute force variants (single username, multiple passwords) | DETECTED — 8 different usernames tried |
| FTP brute force variants (same username, multiple passwords) | NOT TESTED — would require additional pcap |
| FTP on non-standard port | NOT TESTED — DPI classifies on port 21 only |
| Encrypted FTP (FTPS) | NOT DETECTABLE — encrypted payload, DPI cannot inspect |
| Threshold sensitivity | ASSUMED: 5 failures in ~12s window; may need tuning per deployment |

## Decision
No approval needed (unattended run). The rule is ready for review:
- **Rule file**: `rules/230.ftp_bruteforce.xml`
- **Attack pcap**: `check/pcap/230.ftp_bruteforce.pcap` (lab-generated)
- **Benign pcap**: `check/pcap/230.ftp_bruteforce_benign.pcap` (lab-generated)
- **Expect file**: `check/expect/230.ftp_bruteforce.csv` (12 lines)
- **Lab files**: `check/lab/230.ftp_bruteforce/` (README, docker-compose.yml, attack.py)
