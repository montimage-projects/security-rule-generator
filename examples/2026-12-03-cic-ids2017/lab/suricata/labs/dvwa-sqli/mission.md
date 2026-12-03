# Mission: Traces of a short SQL injection burst against the real DVWA by a Selenium-driven browser (SQL Injection page over GET, blind page, POST at security medium) and of ordinary use, for Suricata rules 1094020-1094022
- Scope: SQL injection in HTTP requests to DVWA's sqli and sqli_blind pages, by a Selenium-driven browser, for Suricata rules
- Consumer: suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094020, 1094021, 1094022; suricata.sh probe http
- Protocol: HTTP over TCP 80 (cleartext)
- Standards: T1190 Exploit Public-Facing Application (https://attack.mitre.org/techniques/T1190/, fetched 2026-12-03); CAPEC-66 SQL Injection, CAPEC-7 Blind SQL Injection (capec.mitre.org, fetched 2026-12-03); CVE: none — DVWA is deliberately vulnerable
- Method: CAPEC-66 execution flow (probe with a quote, find the column count with ORDER BY, extract with UNION SELECT) and CAPEC-7 (boolean and time conditions) → Selenium types each payload into the id field; at medium level the drop-down's option value is rewritten, as an intercepting proxy would
- Tool modes: Selenium + Chromium = GET form (sqli, low) — attack; GET form (sqli_blind, low) — attack-blind; POST form (sqli, medium) — attack-post
- Traces: attack.pcap — GET form: 15 payloads in /vulnerabilities/sqli/?id= within about a minute (quote probe, OR tautologies, ORDER BY, UNION SELECT of version, schema and the users table); DVWA answers with a MariaDB syntax error and with the dumped password hashes; rules 1094020 (SQLi in http.uri) and 1094022 (SQL syntax error in the reply) fire
- Traces: attack-blind.pcap — GET form: 7 boolean and time-based payloads in /vulnerabilities/sqli_blind/?id=; rule 1094020 fires
- Traces: attack-post.pcap — POST form: 5 numeric payloads (OR, UNION SELECT, ORDER BY, SLEEP) in the id body field at security medium; rule 1094021 (SQLi in the decoded form body) fires
- Traces: benign.pcap — ids 1-5 on both pages, names and a guestbook message with SQL words used as words (O'Brien, select a size, union station); rules 1094020-1094022 stay silent
- Generator: lab — a real browser shows how it encodes the payloads, and the real DVWA and MariaDB give the error reply
- Server/client: victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- Destination: ~/experiments/cic-ids2017-rulegen/suricata/repo/labs/dvwa-sqli (named by the requester)
- Out of scope: HTTPS, automated tools (sqlmap), injection through cookies or headers

## Log
- 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-blind.pcap, attack-post.pcap, benign.pcap
