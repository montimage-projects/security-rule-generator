# Mission: Produce password-guessing traces against DVWA driven by a real browser through Selenium (DVWA brute-force page by GET, DVWA login form by POST) and a benign trace of people logging in with typos
- Scope: HTTP password guessing against DVWA over cleartext HTTP (TCP 80), sent through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093001-1093004 (issue #90, CIC-IDS2017 "Web Attack - Brute Force", DVWA attacked with an in-house Selenium framework)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093001, 1093002, 1093003, 1093004; snort.sh probe http_inspect
- Protocol: HTTP/1.1 over TCP 80
- Standards: T1110.001 Brute Force: Password Guessing (attack.mitre.org/techniques/T1110/001/, fetched 2026-12-03 with fetch_intel.py); CAPEC-49 Password Brute Forcing and CAPEC-112 Brute Force (capec.mitre.org, fetched 2026-12-03; mapped from T1110.001 by fetch_intel.py --capec); no CVE (DVWA is deliberately vulnerable)
- Tool modes: DVWA Brute Force module (GET form, vulnerabilities/brute/source/low.php) - traced (attack.pcap); DVWA login form (POST with user_token, login.php) - traced (attack-login.pcap); DVWA medium/high/impossible levels (sleep and lock-out) - not traced (the description gives no level; low is DVWA's usual training level)
- Method: DVWA sources fetched 2026-12-03 (login.php, vulnerabilities/brute/source/low.php) -> a Selenium 4 script drives headless Chromium the way a person would: loads the form, types user name and password, clicks Login, one guess about every 2 s, from a common-password list, the right password last
- Traces: attack.pcap - mode DVWA Brute Force page: 81 GET /vulnerabilities/brute/?username=admin&password=..&Login=Login in about 3 minutes, 80 failures ("Username and/or password incorrect.") then success; more than 10 guesses in every 60 s
- Traces: attack-login.pcap - mode DVWA login form: 41 POST /login.php (username, password, Login, user_token) after a logout, 40 failures ("Login failed") then success; more than 10 guesses in 60 s
- Traces: benign.pcap - three people log in at typing pace (6-7 s between tries): the brute page with two typos then success, login.php with one typo, login.php with three typos; at most 10 password submissions in any 60 s and at most 4 failures in any 60 s
- Generator: lab - DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, CSRF token, resource loads) the description names; rates need a real capture
- Server/client: victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- Destination: labs/1093001.dvwa_brute_force in the scratch rules repo (named by the caller); traces copied to examples/2026-12-03-cic-ids2017/lab/snort/
- Out of scope: other DVWA modules, HTTP basic/digest authentication, other web applications

## Log
- 2026-12-03: snort-rule-generator issue #90 Web Attack - Brute Force -> attack.pcap, attack-login.pcap, benign.pcap
