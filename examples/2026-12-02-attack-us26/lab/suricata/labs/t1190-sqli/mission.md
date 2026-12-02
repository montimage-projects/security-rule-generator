# Mission: Traces of SQL injection against the DVWA SQL Injection module (GET and POST id) and of normal DVWA use, for Suricata rules 1092010 and 1092011
- Scope: SQL injection in HTTP request parameters (URI query and form body) against a web server, for Suricata SQLi rules
- Consumer: suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- Protocol: HTTP over TCP 80 (cleartext)
- Standards: T1190 Exploit Public-Facing Application (https://attack.mitre.org/techniques/T1190/, fetched 2026-12-02); CAPEC-66 SQL Injection (https://capec.mitre.org/data/definitions/66.html, fetched 2026-12-02; not mapped to T1190 in the CAPEC bundle, chosen by description); CWE-89 (not checked)
- Method: CAPEC-66 and the DVWA SQL Injection module (vulnerabilities/sqli, parameter id, GET at low security and POST at medium) → the lab sends classic tautology, UNION, time-based and comment-terminated injections as DVWA would receive them
- Traces: attack.pcap — 13 GET /vulnerabilities/sqli/?id=<injection>; rule 1092010 (SQLi pattern in the normalized URI) fires
- Traces: attack-post.pcap — 5 POST /vulnerabilities/sqli/ with id=<injection> in the form body; rule 1092011 (SQLi pattern in the url-decoded body) fires
- Traces: benign.pcap — numeric ids, an apostrophe in a name, the words union/select apart, normal form POSTs; rules 1092010 and 1092011 stay silent
- Traces: benign-body.pcap — 3 non-form bodies (JavaScript with $('#id') selectors and ||, JSON and HTML with ; and short command-like words); rules 1092011, 1092031 and 1092034 stay silent (body-rule look-alike, added after review)
- Generator: lab — HTTP framing and parsing by a real server stack (nginx), stdlib client
- Server/client: victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client
- Destination: ~/experiments/attack-us26-rulegen/suricata/repo/labs/t1190-sqli (named by the requester)
- Out of scope: database responses, sqlmap fingerprinting, SQLi in cookies or headers, HTTPS

## Log
- 2026-12-02: benign.pcap expectation corrected from 13 to 12 requests (the brief miscounted: the benign payload file holds 12 requests); trace regenerated
- 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-post.pcap, benign.pcap
- 2026-12-02: look-alike request from the rule writer (false-positive probe of the body rules) → benign-body.pcap
