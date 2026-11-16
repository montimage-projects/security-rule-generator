# MMT Rule Generator — Final Report

## Result: COMPLETE — Rule 230.ftp_brute_force.xml

The rule compiles with `-Werror`, detects FTP brute force on the attack pcap, and is silent on benign FTP traffic.

## Evidence

### Compilation
```bash
scripts/test_rule.sh --rule rules/230.ftp_brute_force.xml --id 230 --attack check/pcap/230.ftp_brute_force.pcap --benign check/pcap/230.ftp_brute_force_benign.pcap
```
**PASS compile** — `230.so` built with `-Werror`
**PASS lint** — no chained comparisons

### Attack Detection (12 alerts)
```bash
scripts/test_rule.sh --rule rules/230.ftp_brute_force.xml --id 230 --attack check/pcap/230.ftp_brute_force.pcap
```
**PASS attack** — `230.ftp_brute_force.pcap`: **12 alert(s)** for rule 230 (need >= 1)

Evidence pcap: `check/pcap/230.ftp_brute_force.pcap` (lab-generated, 225 packets, vsftpd server with 15 failed logins producing 530 responses).

### Benign Traffic (0 alerts — no false positives)
```bash
scripts/test_rule.sh --rule rules/230.ftp_brute_force.xml --id 230 --benign check/pcap/230.ftp_brute_force_benign.pcap
```
**PASS benign** — `230.ftp_brute_force_benign.pcap`: **0 alerts**

Evidence pcap: `check/pcap/230.ftp_brute_force_benign.pcap` (lab-generated, 23 packets, single successful FTP login).

### Valgrind
**PASS** — No memory errors detected.

### Regression
```bash
scripts/regression.sh --out <work>/regression-post.txt
```
**OK 230.ftp_brute_force** — new rule passes regression. Pre-existing failure: `19.SQLI` (unchanged from baseline).

## Uncertainty

| Item | Status |
|------|--------|
| Distributed brute force (multiple source IPs) | Not detected — rule targets single-IP brute force |
| Very slow brute force (>60s window) | Not detected — window is 60s |
| FTPS/TLS-wrapped FTP | Not detectable — MMT-DPI cannot inspect encrypted payloads |
| Single failed login (below threshold) | Not an attack — rule requires ≥4 failed sessions from same IP |

## Decision

No approval needed — unattended run. The rule is ready for integration:
- **Rule file**: `rules/230.ftp_brute_force.xml`
- **Attack pcap**: `check/pcap/230.ftp_brute_force.pcap`
- **Benign pcap**: `check/pcap/230.ftp_brute_force_benign.pcap`
- **Lab source**: `check/lab/49.ftp_brute_force/` (vsftpd via fauria/vsftpd:latest, Python 3.12 ftplib attacker)

## PR/Issue

PR: no (no origin remote)
Issue: no (unattended run)
