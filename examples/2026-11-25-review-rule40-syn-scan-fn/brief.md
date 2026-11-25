# Brief — review of rule 40

Request as received (a lab reproduction, no evidence attached):

> rule 40 (TCP SYN scan) misses real nmap SYN scans: fast scans whose probes share a timestamp never chain, and slow scans paced beyond its window are missed.

- Rule: mmt-security rule 40, `rules/40.TCP_SYN_scan.xml`, "Probable TCP SYN/connect scan (4 different attempts in a row on different ports)", origin `fork` (montimage-projects/mmt-security at commit 1f4a603). The test bed's file is identical to the audited original.
- Complaint type: false negative (`report.source` lab_reproduction).
- Two claims to test: (1) probes with identical timestamps never chain, because every step uses `delay_min="0+"` (strictly later); (2) scans slower than the 10 ms window are missed (nmap `-T2`, `--max-rate 50`).
- Upstream-measured recall before this run: rule 40 alerts on one stock check only, `47.idle_scan` (5 alerts). No stock check holds an nmap `-sS` scan.
- No capture, alert sample or engine version came with the request. The review made its own lab captures.
