# Mission: Produce SQL-injection traces against DVWA (sqlmap run and manual GET/POST injections) and a benign DVWA browsing trace
- Scope: SQL injection against DVWA's "SQL Injection" page over cleartext HTTP (TCP 80), for Snort 3 rules sids 1091010-1091013 (issue #91, T1190 "SQL Injection" against DVWA)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091010, 1091011, 1091012, 1091013; snort.sh probe http_inspect
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1190 Exploit Public-Facing Application (attack.mitre.org/techniques/T1190/, fetched 2026-12-02); CAPEC-66 SQL Injection (fetched 2026-12-02); no CVE (DVWA is deliberately vulnerable; no product CVE)
- Method: CAPEC-66 execution flow (probe for injectable parameters, then extract data) on DVWA vulnerabilities/sqli (source low.php: $id concatenated into "SELECT first_name, last_name FROM users WHERE user_id = '$id'", errors printed with mysqli_error) → sqlmap 1.10.11 with its default User-Agent against id (techniques B,E,U; banner and current user), and a manual attacker in a browser-like client sending classic payloads by GET and by POST (low.php reads $_REQUEST).
- Traces: attack.pcap — a sqlmap run (User-Agent "sqlmap/1.10.11#pip (https://sqlmap.org)", boolean, error-based and UNION payloads in the id parameter, MySQL error pages in replies); rules 1091010 (SQLi in URI), 1091012 (sqlmap User-Agent) and 1091013 (MySQL syntax error in a reply) fire
- Traces: attack-manual.pcap — manual injections with a Firefox User-Agent: GET id=1' (error), id=1' OR '1'='1, UNION SELECT user,password FROM users#, and the same as POST bodies; rules 1091010, 1091011 (SQLi in POST body) and 1091013 fire, rule 1091012 stays silent
- Traces: benign.pcap — DVWA login and browsing, legitimate id=1..5 lookups by GET and POST, and a search-like query whose words include "union" and "select" without SQL syntax; rules 1091010-1091013 stay silent
- Generator: lab — DVWA and sqlmap are runnable; real request framing and real MySQL error pages are needed
- Server/client: victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12; Apache, PHP, MariaDB in one container); generator built from python:3.12-slim + sqlmap 1.10.11 + requests 2.32.3
- Destination: labs/1091010.dvwa_sqli in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: blind time-based runs, DVWA medium/high security levels, other DVWA modules (T1210 mission)

## Log
- 2026-12-02: error-page expectations corrected to http.file_data (DVWA replies are gzip-encoded, so "http contains" never saw the text); no regeneration.
- 2026-12-02: snort-rule-generator issue #91 T1190 → attack.pcap, attack-manual.pcap, benign.pcap
