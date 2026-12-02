# Mission: Produce DVWA web-application attack traces driven by a real browser through Selenium (brute force, OS command injection, reflected and stored XSS, file inclusion) and a benign Selenium browsing trace
- Scope: web-application attacks against DVWA's vulnerable modules over cleartext HTTP (TCP 80), sent through a Selenium-driven headless Chromium, for Snort 3 rules sids 1091020-1091024 (issue #91, T1210 "Web application attack", tools "DVWA, In-house selenium framework")
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091020, 1091021, 1091022, 1091023, 1091024; snort.sh probe http_inspect
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1210 Exploitation of Remote Services (attack.mitre.org/techniques/T1210/, fetched 2026-12-02; the dataset label); T1190 Exploit Public-Facing Application (fetched 2026-12-02; DVWA is a public-facing web application); CAPEC-63 Cross-Site Scripting, CAPEC-88 OS Command Injection, CAPEC-126 Path Traversal, CAPEC-49 Password Brute Forcing (each fetched 2026-12-02 with fetch_intel.py; see rulegen/snort.md); no CVE (DVWA is deliberately vulnerable)
- Method: DVWA module sources (vulnerabilities/brute, exec, xss_r, xss_s, fi; low.php of each) → a Selenium 4 script drives headless Chromium the way a person would: fills the forms and clicks the buttons (brute-force login form, ping form, name form, guestbook) or types the URL (file inclusion), on security level "low".
- Traces: attack-brute.pcap — 16 login attempts on vulnerabilities/brute/ (GET username/password/Login) within about 1 minute, 15 failures then success; rule 1091024 (>10 GET requests carrying password= in 60 s by_src) fires
- Traces: attack-cmdi.pcap — 3 POSTs to vulnerabilities/exec/ with ip=127.0.0.1 followed by ";", "&&" or "|" and a shell command; rule 1091022 (command separator + shell command in a form value) fires
- Traces: attack-xss.pcap — 3 reflected XSS payloads in vulnerabilities/xss_r/?name= and 2 stored XSS payloads POSTed to vulnerabilities/xss_s/; rules 1091020 (XSS in URI) and 1091021 (XSS in POST body) fire
- Traces: attack-lfi.pcap — 3 file-inclusion URLs on vulnerabilities/fi/?page= (../ traversal to /etc/passwd, absolute /etc/passwd, php://filter); rule 1091023 (traversal or local-file scheme in URI) fires
- Traces: benign.pcap — the same Selenium browser logs in once, uses every module with legitimate input (one correct login on the brute page, ip=127.0.0.1, name=Alice, a guestbook message, page=include.php) and reads the instructions; rules 1091020-1091024 stay silent
- Generator: lab — DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, resource loads) the task describes
- Server/client: victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- Destination: labs/1091020.dvwa_web_attacks in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: SQL injection (T1190 mission), CSRF, file upload, DVWA medium/high levels

## Log
- 2026-12-02: snort-rule-generator issue #91 T1210 → attack-brute.pcap, attack-cmdi.pcap, attack-xss.pcap, attack-lfi.pcap, benign.pcap
