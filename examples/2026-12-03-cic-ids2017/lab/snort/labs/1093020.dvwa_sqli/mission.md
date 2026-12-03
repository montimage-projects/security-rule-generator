# Mission: Produce a short SQL-injection burst against DVWA driven by a real browser through Selenium, and a benign trace of ordinary ids and free text
- Scope: SQL injection typed into DVWA's SQL Injection and SQL Injection (Blind) pages over cleartext HTTP (TCP 80) through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093020-1093022 (issue #90, CIC-IDS2017 "Web Attack - SQL Injection", short attack, DVWA attacked with an in-house Selenium framework)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093020, 1093021, 1093022
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1190 Exploit Public-Facing Application (attack.mitre.org/techniques/T1190/, fetched 2026-12-03); CAPEC-66 SQL Injection (capec.mitre.org, fetched 2026-12-03); no CVE (DVWA is deliberately vulnerable)
- Tool modes: DVWA SQL Injection page GET id= (error, boolean, UNION) - traced; SQL Injection (Blind) page GET id= (boolean, time) - traced; POST-based injection (DVWA medium level) - not traced; sqlmap - not traced (the description names Selenium)
- Method: DVWA sources fetched 2026-12-03 (vulnerabilities/sqli and sqli_blind low.php: id is put between quotes in the query, errors printed) -> a Selenium 4 script types classic manual payloads in the User ID field and clicks Submit, one every 1-2 s, about a minute in all
- Traces: attack.pcap - 9 payloads on /vulnerabilities/sqli/?id=..&Submit=Submit (lone quote, tautologies, ORDER BY, UNION SELECT incl. information_schema) and 5 on /vulnerabilities/sqli_blind/ (boolean, SLEEP, SUBSTRING, subquery); the lone quote makes MySQL print a syntax error
- Traces: benign.pcap - ids 1-5 and 1, 3, 7 on the same pages, and names with quotes and SQL words (O'Brien, "Rock 'n' roll and blues", "union select menu", "it's 1=1 simple") on the XSS page
- Generator: lab - DVWA is runnable; Selenium gives the real browser encoding; the error reply needs the real MySQL
- Server/client: victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- Destination: labs/1093020.dvwa_sqli in the scratch rules repo; traces copied to examples/2026-12-03-cic-ids2017/lab/snort/
- Out of scope: sqlmap and other automated scanners, injection in cookies or headers, other databases

## Log
- 2026-12-03: snort-rule-generator issue #90 Web Attack - SQL Injection -> attack.pcap, benign.pcap
