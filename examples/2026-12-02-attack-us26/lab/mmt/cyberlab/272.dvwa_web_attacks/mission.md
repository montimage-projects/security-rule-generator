# Mission: web application attacks against DVWA (XSS, command injection, file inclusion, login brute force), and normal DVWA use to the same server, for MMT rules 272 to 275
- Scope: DVWA web application attacks other than SQL injection, sent in HTTP parameters to a DVWA-shaped web server, for mmt-security rules (issue #91, T1210)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 272, 273, 274 (attack.pcap) and 275 (attack-brute.pcap), probe_attrs.sh on tcp.p_payload
- Protocol: HTTP/1.1 over TCP 80 (cleartext)
- Standards: T1210 Exploitation of Remote Services, T1190 Exploit Public-Facing Application, T1110.001 Password Guessing (attack.mitre.org, fetched 2026-12-02); CAPEC-63 Cross-Site Scripting, CAPEC-88 OS Command Injection, CAPEC-126 Path Traversal, CAPEC-49 Password Brute Forcing (capec.mitre.org, fetched 2026-12-02); no CVE (DVWA is deliberately vulnerable)
- Method: DVWA source (https://github.com/digininja/DVWA: vulnerabilities/xss_r, xss_d, xss_s, exec, fi, brute; low.php and medium.php parameters and filters) and OWASP attack pages (XSS, Command Injection, Path Traversal) → the generator sends each module's documented attack forms, including the medium-level filter bypasses, in DVWA's own parameters, and a brute force of 25 common passwords one every 0.4 s like a Selenium loop. Departure: a static nginx stands in for DVWA (it answers 200 and runs nothing); no command, file read or script runs
- Traces: attack.pcap — 10 XSS (reflected, DOM, stored; script tags, case and nesting bypasses, event handlers, javascript: URL), 8 command injection (; | || && backtick $()), 8 file inclusion (traversal, medium bypass, absolute path, php://filter, file://, double encoding, Windows path, data://); rules 272, 273, 274 fire on their own variants
- Traces: attack-brute.pcap — 25 GET vulnerabilities/brute/?username=admin&password=<guess>&Login=Login, 0.4 s apart; rule 275: 10 password submissions from one source within 60 s, fires
- Traces: benign.pcap — 16 normal DVWA requests: names, a guestbook entry with ; and <3, simple bold markup, ping of 127.0.0.1 and a LAN address, include.php, one failed and one good login, one brute-page login, a CSRF password change, searches with & ; | and the word echo; rules 272-275 stay silent
- Generator: lab — rule 275 counts requests in a 60 s window, so it needs real pacing; the other rules need real request framing
- Server/client: nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/272.dvwa_web_attacks (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: SQL injection (mission 269.http_sqli), file upload, CSRF, a running DVWA, HTTPS

## Log
- 2026-12-02: issue #91 T1210 web-attack rules 272-275 need DVWA attack traces → attack.pcap, attack-brute.pcap, benign.pcap
