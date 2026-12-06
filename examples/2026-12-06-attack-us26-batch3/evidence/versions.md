# Batch-3 versions

| Component | Version | Notes |
|---|---|---|
| Host | DGX `dgx-spark`, Ubuntu 24.04.4, arm64, Docker 29.2.1 | shared host |
| Snort 3 | 3.7.3.0, image `snort-rule-generator/snort:3.7.3.0` (7a0cabd7a93c) | batch 2's image |
| Suricata 7 | 7.0.17, `jasonish/suricata:7.0.17@sha256:6f915ca6…` (0b51818c4e0a) | batch 2's image |
| MMT | MMT-Security 1.2.20 a78a4fd + MMT-DPI 1.10.3 6a0afb46, image `attack-us26-b2/mmt:1.2.20` (614da58b8547) | batch 2's image and Docker shim |
| cyberlab | 123cef8 (SKILL.md version 1.8.0) | main unchanged on 2026-12-06 |
| Repo clone | d6b1d86 + this bundle synced from the Mac | `~/workspace/montimage-projects/srg-attack-us26-b3` |
| Skills | mmt-rule-generator 1.17.0, snort-rule-generator 1.9.0, suricata-rule-generator 1.9.0 | as in the clone |
| Harness | pilot scripts with the `run_one.sh` fix, batch 2's `scripts-b2` copies | no edits; see `scripts/README.md` |
| Lab tools | Samba 4.19.5, impacket 0.12.0, Postfix 3.7.11, swaks, Apache, nmap, net-snmp, tftp-hpa, vsftpd 3.0.5, BIND 9.18, OpenSSH 9.6p1, Dropbear 2022.83, steghide 0.5.1, TShark 4.2.5 | per lab in `lab/shared/G*/README.md` |

Batch 2's cross-fire matrices and `pilot-pcaps/README.md` are folded here into `crossfire/hits.csv` (one row per
engine, sid and trace with alerts) and `scripts/README.md`.
