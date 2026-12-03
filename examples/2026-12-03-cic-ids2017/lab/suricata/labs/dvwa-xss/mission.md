# Mission: Traces of cross-site scripting payloads sent to the real DVWA by a Selenium-driven browser (reflected, stored, DOM) and of ordinary use of the same pages, for Suricata rules 1094010-1094012
- Scope: XSS payloads in HTTP requests to DVWA's xss_r, xss_s and xss_d pages, by a Selenium-driven browser, for Suricata rules
- Consumer: suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094010, 1094011, 1094012; suricata.sh probe http
- Protocol: HTTP over TCP 80 (cleartext)
- Standards: T1059.007 Command and Scripting Interpreter: JavaScript (https://attack.mitre.org/techniques/T1059/007/, fetched 2026-12-03); CAPEC-63 Cross-Site Scripting (XSS), CAPEC-591 Reflected XSS, CAPEC-592 Stored XSS, CAPEC-588 DOM-Based XSS (capec.mitre.org, fetched 2026-12-03); CVE: none — DVWA is deliberately vulnerable
- Method: CAPEC-591/592/588 execution flows (inject script markup into a parameter the page echoes) → Selenium types each payload into DVWA's name field (xss_r, GET), guestbook message (xss_s, POST, maxlength 50) or opens xss_d with it in the default parameter
- Tool modes: Selenium + Chromium = GET form (xss_r) — attack; POST form (xss_s) — attack-stored; URL navigation (xss_d) — attack-dom
- Traces: attack.pcap — GET form: 12 reflected payloads in /vulnerabilities/xss_r/?name= (script tags, event handlers, javascript: URLs), echoed back by DVWA; rule 1094010 (XSS markup in http.uri) fires
- Traces: attack-stored.pcap — POST form: 5 guestbook messages with script markup; rule 1094011 (XSS markup in the decoded form body) fires
- Traces: attack-dom.pcap — URL navigation: 4 /vulnerabilities/xss_d/?default=<payload>; rule 1094010 fires
- Traces: benign.pcap — 6 ordinary names (one with an apostrophe, one with < and >, one with &), 3 guestbook messages mentioning javascript and onload= as words, 4 language choices; rules 1094010-1094012 stay silent
- Generator: lab — a real browser shows how it encodes the payloads in the URI and body
- Server/client: victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- Destination: ~/experiments/cic-ids2017-rulegen/suricata/repo/labs/dvwa-xss (named by the requester)
- Out of scope: HTTPS, XSS through headers or JSON, exploitation of the victim's browser

## Log
- 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-stored.pcap, attack-dom.pcap, benign.pcap
