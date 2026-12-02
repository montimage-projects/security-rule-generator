# Mission: Ares botnet agent-to-C2 HTTP traffic (hellos, command output, screenshot upload), and a normal REST client on the same port, for MMT rules 270 and 271
- Scope: Ares (sweetsoftware/Ares, Dec 2017) agent/C2 HTTP exchange on TCP 8080, for mmt-security C2 rules (issue #91, T1203 labelled, C2 over web protocols)
- Consumer: mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 270 (agent requests) and 271 (C2 responses), probe_attrs.sh on tcp.p_payload http.uri http.server
- Protocol: HTTP/1.0 responses and HTTP/1.1 requests over TCP 8080 (Ares README: runserver -p 8080)
- Standards: T1071.001 Application Layer Protocol: Web Protocols, T1113 Screen Capture, T1041 Exfiltration Over C2 Channel, T1203 Exploitation for Client Execution (the dataset's label) (attack.mitre.org, fetched 2026-12-02); CAPEC none mapped to T1071.001 or T1203 (stix-capec.json, checked 2026-12-02); no CVE
- Method: Ares source (https://github.com/sweetsoftware/Ares: agent/agent.py run loop, server_hello, send_output, upload, screenshot; server/api/__init__.py routes; server/ares.py Server header; requirements.txt requests 2.18.4, Werkzeug 0.12.2) → the server emulates the three agent routes and the header, the agent emulates the request sequence on python-requests 2.18.4. Departure: emulators (the real server needs an admin session to queue commands; the real agent executes commands and takes real screenshots, which safety.md forbids)
- Traces: attack.pcap — 12 s of an agent: hellos every 1 s (0.5 s while active), "screenshot" queued on the 4th hello (report + multipart upload of a .png), "uname -a" on the 7th (canned report); rule 270: POST /api/<user>_<8+ digits>/(hello|report|upload), fires on each; rule 271: response header Server: Ares, fires on each
- Traces: benign.pcap — the same python-requests library against a REST API that says Server: nginx: device status posts, item listing, a multipart upload, /api/team_42/report and /api/alice_smith/hello; rules 270 and 271 stay silent
- Generator: lab — real python-requests framing and a real HTTP server; the request sequence follows the agent source
- Server/client: python:3.12-slim victim running ares_server.py (stdlib); python:3.6-slim + requests 2.18.4 generator running ares_agent.py / rest_client.py
- Destination: ~/experiments/attack-us26-rulegen/mmt/labs/270.ares_c2 (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: Ares over HTTPS (no signal in cleartext), keylogging (not in this Ares version), the operator web UI

## Log
- 2026-12-02: issue #91 T1203 Ares C2 rules 270/271 need agent/C2 traces → attack.pcap, benign.pcap
