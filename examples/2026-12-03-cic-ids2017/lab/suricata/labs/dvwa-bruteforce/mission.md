# Mission: Traces of password guessing against the real DVWA (Brute Force module over GET, login.php over POST, and a slow variant) and of one ordinary user logging in with typos, for Suricata rules 1094001-1094003
- Scope: password guessing against the DVWA login forms over cleartext HTTP, by a Selenium-driven browser, for Suricata rules
- Consumer: suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094001, 1094002, 1094003; suricata.sh probe http
- Protocol: HTTP over TCP 80 (cleartext)
- Standards: T1110.001 Brute Force: Password Guessing (https://attack.mitre.org/techniques/T1110/001/, fetched 2026-12-03); CAPEC-49 Password Brute Forcing (https://capec.mitre.org/data/definitions/49.html, fetched 2026-12-03); CVE: none — password guessing exploits no vulnerability
- Method: CAPEC-49 execution flow (try passwords from a common list for one known account) → Selenium types each guess into DVWA's own form and clicks Login, at the browser's natural pace (attack) or one guess every 5 s (attack-slow); the last guess of attack and attack-post is the right one
- Tool modes: Selenium + Chromium = GET form submit (Brute Force module) — attack, attack-slow; POST form submit (login.php with its user_token) — attack-post
- Traces: attack.pcap — GET form submit: DVWA setup and one admin login, then 41 GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login (40 wrong, 1 right) at browser pace; rules 1094001 (>=10 password= GETs in 120 s by_src) and 1094003 (>=10 "Username and/or password incorrect." replies in 300 s by_dst) fire
- Traces: attack-slow.pcap — GET form submit: 30 wrong guesses, one every ~5 s; rules 1094001 and 1094003 fire
- Traces: attack-post.pcap — POST form submit: 41 POST /login.php username=admin&password=<guess>&Login=Login&user_token=… (40 wrong, 1 right); rule 1094002 (>=10 login POSTs with password= in 120 s by_src) fires
- Traces: benign.pcap — one user: 2 login typos then the right password, browsing, one wrong and one right try on the Brute Force page, a password change; rules 1094001-1094003 stay silent
- Generator: lab — the rules count requests and replies in a time window, so the trace needs real request pacing from a real browser and real DVWA replies
- Server/client: victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- Destination: ~/experiments/cic-ids2017-rulegen/suricata/repo/labs/dvwa-bruteforce (named by the requester)
- Out of scope: HTTPS, CAPTCHA module, password spraying across many accounts, distributed guessing

## Log
- 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-slow.pcap, attack-post.pcap, benign.pcap
