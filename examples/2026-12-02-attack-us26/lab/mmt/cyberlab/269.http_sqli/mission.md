# Mission: SQL injection requests against DVWA's sqli pages, and normal DVWA use plus near-miss searches to the same server, for MMT rule 269
- Scope: SQL injection in HTTP parameters against a DVWA-shaped web server, for an mmt-security rule (issue #91, T1190)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rule 269, probe_attrs.sh on tcp.p_payload http.uri
- Protocol: HTTP/1.1 over TCP 80 (cleartext)
- Standards: T1190 Exploit Public-Facing Application (attack.mitre.org, fetched 2026-12-02); CAPEC-66 SQL Injection (capec.mitre.org, fetched 2026-12-02); no CVE (DVWA is deliberately vulnerable; no product CVE applies)
- Method: DVWA source (https://github.com/digininja/DVWA, vulnerabilities/sqli and sqli_blind, low.php GET id and medium.php POST id) and OWASP SQL Injection (https://owasp.org/www-community/attacks/SQL_Injection) → the generator sends the documented injection forms (quote tautology, UNION SELECT, ORDER BY probing, comments, blind SLEEP and boolean, sqlmap-style error-based and UNION ALL NULL probes) in DVWA's id parameter. Departure: a static nginx stands in for DVWA (it answers 200 and runs no SQL), because the rule reads only the request
- Traces: attack.pcap — 14 injection requests, GET and POST, plain, comment-obfuscated and double-encoded; rule 269: SQL structure in the decoded request line or body, fires on every request
- Traces: benign.pcap — 12 normal DVWA requests (id=1..5, POST id=3) and searches with apostrophes, "select ... from", "and/or" words and an "or" filter; rule 269 stays silent
- Generator: lab — a real HTTP client and server produce the request framing (request line, headers and body in one segment); payload values come from the sources above
- Server/client: nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/269.http_sqli (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: a running DVWA with a database, HTTPS, injection in cookies or headers

## Log
- 2026-12-02: issue #91 T1190 SQLi rule 269 needs DVWA SQLi traces → attack.pcap, benign.pcap
