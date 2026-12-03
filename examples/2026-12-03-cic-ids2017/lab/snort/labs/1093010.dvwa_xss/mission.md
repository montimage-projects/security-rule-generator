# Mission: Produce reflected, stored and DOM XSS traces against DVWA driven by a real browser through Selenium, and a benign trace of ordinary input on the same pages
- Scope: cross-site scripting payloads sent to DVWA over cleartext HTTP (TCP 80) through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093010-1093011 (issue #90, CIC-IDS2017 "Web Attack - XSS", DVWA attacked with an in-house Selenium framework)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093010, 1093011
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1059.007 Command and Scripting Interpreter: JavaScript (attack.mitre.org/techniques/T1059/007/, fetched 2026-12-03; the injected script runs in the victim's browser); T1190 Exploit Public-Facing Application (fetched 2026-12-03); CAPEC-63 Cross-Site Scripting (XSS), CAPEC-591 Reflected XSS, CAPEC-592 Stored XSS (capec.mitre.org, fetched 2026-12-03); no CVE (DVWA is deliberately vulnerable)
- Tool modes: DVWA XSS (Reflected) GET name= - traced; XSS (Stored) POST txtName/mtxMessage - traced; XSS (DOM) GET default= - traced; medium/high levels (filtered tags) - not traced
- Method: DVWA sources fetched 2026-12-03 (vulnerabilities/xss_r, xss_s low.php; xss_d index.php) -> a Selenium 4 script types payloads in the forms and clicks, or opens the URL with the payload; script tags (mixed case), img/svg/body/iframe event handlers, javascript: URLs, one double-encoded try
- Traces: attack.pcap - 8 reflected payloads in /vulnerabilities/xss_r/?name=, 4 stored payloads POSTed to /vulnerabilities/xss_s/, 3 DOM payloads in /vulnerabilities/xss_d/?default=, 1 double-encoded try
- Traces: benign.pcap - the same three pages with names (O'Brien, Tom & Jerry, "I <3 this lab"), guestbook text that names script/onload and uses < and quotes, language choices; no tag or handler
- Generator: lab - DVWA is runnable and Selenium + Chromium give the real browser encoding of typed payloads
- Server/client: victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- Destination: labs/1093010.dvwa_xss in the scratch rules repo; traces copied to examples/2026-12-03-cic-ids2017/lab/snort/
- Out of scope: XSS in headers or cookies, XSS in JSON APIs, other web applications

## Log
- 2026-12-03: snort-rule-generator issue #90 Web Attack - XSS -> attack.pcap, benign.pcap
