# Mission: Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034
- Scope: DVWA web application attacks in HTTP requests (XSS, password guessing, OS command injection) against a web server, for Suricata rules
- Consumer: suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- Protocol: HTTP over TCP 80 (cleartext)
- Standards: T1210 Exploitation of Remote Services (https://attack.mitre.org/techniques/T1210/, fetched 2026-12-02); T1110.001 Brute Force: Password Guessing (https://attack.mitre.org/techniques/T1110/001/, fetched 2026-12-02); CAPEC-63 Cross-Site Scripting, CAPEC-88 OS Command Injection, CAPEC-49 Password Brute Forcing (fetched 2026-12-02, chosen by description)
- Method: DVWA modules xss_r (GET name), xss_s (POST mtxMessage), brute (GET username/password/Login), login.php (POST), exec (POST ip) → the lab sends the requests a selenium- or script-driven attack would send to each module
- Traces: attack-xss.pcap — 9 reflected XSS GETs and 5 stored XSS POSTs; rule 1092030 (XSS in URI) and rule 1092031 (XSS in body) fire
- Traces: attack-brute.pcap — 25 GET /vulnerabilities/brute/?username=admin&password=<guess>; rule 1092032 (>=10 GET with password= in 60 s by_src) fires
- Traces: attack-brute-post.pcap — 25 POST /login.php username=admin&password=<guess>; rule 1092033 (>=10 POST bodies with password= in 60 s by_src) fires
- Traces: attack-cmdi.pcap — 8 POST /vulnerabilities/exec/ ip=<address><separator><command>; rule 1092034 fires
- Traces: benign.pcap — one login per form, page browsing, harmless guestbook text, pings of an address and a host name; rules 1092030-1092034 stay silent
- Generator: lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- Server/client: victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- Destination: ~/experiments/attack-us26-rulegen/suricata/repo/labs/t1210-webattack (named by the requester)
- Out of scope: DVWA responses (login failed text), CSRF, file inclusion and upload modules, HTTPS

## Log
- 2026-12-02: suricata-rule-generator request for issue #91 → attack-xss.pcap, attack-brute.pcap, attack-brute-post.pcap, attack-cmdi.pcap, benign.pcap
