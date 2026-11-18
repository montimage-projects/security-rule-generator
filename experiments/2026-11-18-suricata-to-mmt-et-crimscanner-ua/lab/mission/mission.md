# Mission: Produce an attack/benign pair of cleartext HTTP requests for the Suricata ET Open rule sid 2010954 (crimscanner User-Agent): GET requests whose User-Agent contains "crimscanner/" in any case in the attack trace; ordinary GETs, a POST with a crimscanner/ User-Agent, and look-alike User-Agents without the slash in the benign trace
- Scope: HTTP requests carrying the crimscanner scanner User-Agent against a static nginx, for converting Suricata sid 2010954 to mmt-security rule 230
- Consumer: suricata-to-mmt-rule: verify_conversion.sh replays both traces in Suricata (original rule) and mmt-security (converted rule 230); probe_attrs.sh on http.method http.user_agent
- Protocol: HTTP/1.1 over TCP 80 (cleartext)
- Traces: attack.pcap — 3 GET requests with User-Agent "crimscanner/1.0", "CrimScanner/2.1 (+scan)" and "Mozilla/5.0 (compatible; CRIMSCANNER/0.9)", each answered by the server
- Traces: benign.pcap — the same server: GET pages with browser and curl User-Agents, a POST whose User-Agent is "crimscanner/1.0" (the rule needs GET), GETs with "crimscanner-docs" and "notcrimscanner" User-Agents (no slash), each answered; no GET with a User-Agent containing "crimscanner/"
- Generator: lab — the consumer replays the traces in two real engines (Suricata with TCP reassembly and HTTP parsing, MMT-DPI per packet); a real HTTP client/server pair gives real framing and handshakes
- Server/client: nginx:1.27-alpine (answers 200 to everything), python:3.12-slim stdlib http.client (template http-payloads)
- Destination: check/lab/230.et_crimscanner_ua/ in the mmt-security work clone; traces copied to the experiment bundle lab/
- Out of scope: the crimscanner tool itself, any real scan, TLS, other ET rules

## Log
- 2026-11-18: suricata-to-mmt-rule needs attack + benign traces for sid 2010954 → attack.pcap, benign.pcap
