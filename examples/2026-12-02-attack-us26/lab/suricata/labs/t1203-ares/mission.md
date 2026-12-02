# Mission: Traces of the Ares botnet agent talking to its C2 server (hello polling, command output, screenshot attempt, upload) and of a benign python-requests REST client, for Suricata rules 1092020 and 1092021
- Scope: Ares botnet C2 over HTTP (sweetsoftware/Ares), for Suricata C2 rules
- Consumer: suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- Protocol: HTTP over TCP 8080 (Ares agent config default port)
- Standards: T1203 Exploitation for Client Execution (https://attack.mitre.org/techniques/T1203/, fetched 2026-12-02; the label the task gives this capture); T1071.001 Application Layer Protocol: Web Protocols (https://attack.mitre.org/techniques/T1071/001/, fetched 2026-12-02; the C2 channel the rules see); CAPEC none found (no pattern maps to T1203 in the CAPEC bundle)
- Method: Ares source at commit 886afe2: agent/agent.py (server_hello POST /api/<uid>/hello with JSON platform/hostname/username, send_output POST /report, upload POST /upload; uid = username + "_" + uuid.getnode()), server/ares.py (Server: Ares header), server/api/__init__.py → the lab runs the real agent and server; seed.py queues the commands an operator would type
- Traces: attack.pcap — the agent's hello polls, /report posts, a screenshot attempt (no display: a traceback is reported) and an /upload, with Server: Ares replies; rule 1092020 (agent request path) and rule 1092021 (Server: Ares) fire
- Traces: benign.pcap — python-requests 2.18.4 JSON heartbeats every 2 s, /api/v1/report and /api/v1/upload posts to a plain Flask API; rules 1092020 and 1092021 stay silent
- Generator: lab — the real Ares agent and server (real request format, polling timing and server headers)
- Server/client: victim python:2.7.18-slim + Ares server (Flask 0.12.2, Werkzeug 0.12.2) or benign.py on the same stack; generator python:2.7.18-slim + Ares agent (requests 2.18.4) or benign_client.py
- Destination: ~/experiments/attack-us26-rulegen/suricata/repo/labs/t1203-ares (named by the requester)
- Out of scope: the initial infection (exploit or dropper), Windows-only features (key logging is not in Ares at that commit), HTTPS C2

## Log
- 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, benign.pcap
