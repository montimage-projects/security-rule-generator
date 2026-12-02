# Mission: Produce Ares RAT (2016 version, CherryPy server) C2 traces and a benign job-queue API trace
- Scope: Ares Python RAT command-and-control over cleartext HTTP (TCP 8080), 2016 protocol (/api/pop, /api/report, /api/upload), for Snort 3 rules sids 1091030, 1091031, 1091033 (issue #91, T1203 "Botnet attack", tool "Ares, Screenshot and key logging")
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091030, 1091031, 1091033; snort.sh probe http_inspect
- Protocol: HTTP/1.1 over TCP 8080 (Ares default port, cleartext)
- Standards: T1203 Exploitation for Client Execution (attack.mitre.org/techniques/T1203/, fetched 2026-12-02; the dataset label); T1071.001 Application Layer Protocol: Web Protocols (fetched 2026-12-02; the C2 channel itself); no CVE (Ares exploits nothing); CAPEC none found
- Method: Ares source at commit 65503b38406ed2b85b030a5421b2aa2feb64afc1 (2016-06-20, the last version with the keylogger and screenshot modules): server/server.py + conf/server.conf (CherryPy, "response.headers.server: Ares"), agent/python/agent.py + utils.py + modules/upload.py + modules/screenshot.py → the real server and the real agent, unmodified except: server listens on 0.0.0.0 instead of 127.0.0.1; agent SERVER_URL=http://victim:8080 and REQUEST_INTERVAL=1 s (default 10 s); PIL.ImageGrab (Windows-only) replaced by a stub returning a blank 320x200 image; an operator script logs in to the C2 web UI and queues commands (whoami, uname -a, screenshot, upload /etc/hostname). The keylogger module needs pyHook (Windows) and is not loaded by agent.py at this commit, so key logging is not exercised.
- Traces: attack.pcap — agent polls "GET /api/pop?botid=<id>&sysinfo=<os>" every second, every server reply carries "Server: Ares", 3 command results posted to /api/report (whoami, uname -a, help) (botid, output), 2 multipart uploads to /api/upload (field "uploaded": screenshot JPEG, /etc/hostname); rule 1091030 (Server: Ares) fires; rule 1091031 (pop beacon) fires; rule 1091033 (report/upload exfil) fires
- Traces: benign.pcap — a build worker polling a job-queue API on 8080 (GET /api/pop?queue=..&worker=.., POST /api/report JSON, POST /api/upload field "file", POST /api/v1/agents/<id>/hello JSON), server "jobqueue/1.4"; rules 1091030, 1091031, 1091032, 1091033 stay silent
- Generator: lab — a real implementation exists and its request framing (python-requests) matters for the http buffers
- Server/client: victim built from python:2.7-slim + CherryPy 8.9.1 + Ares 65503b3840 server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 65503b3840 agent
- Destination: labs/1091030.ares_c2 in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: the 2017 Flask version (variant lab 1091030.ares_c2-v2017), HTTPS C2, keylogging (Windows-only module)

## Log
- 2026-12-02: Step 6 correction: the trace holds 3 /api/report posts, not 4 (screenshot and upload answer through /api/upload); the brief now says so.
- 2026-12-02: snort-rule-generator issue #91 T1203 → attack.pcap, benign.pcap
