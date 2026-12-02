# Mission: Produce Ares RAT (2017 version, Flask server) C2 traces and a benign job-queue API trace
- Scope: Ares Python RAT command-and-control over cleartext HTTP (TCP 8080), 2017 protocol (POST /api/<agent id>/hello|report|upload), for Snort 3 rules sids 1091030, 1091032, 1091033 (issue #91, T1203 "Botnet attack", tool Ares); variant lab of 1091030.ares_c2
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091030, 1091032, 1091033 (registered with --variant v2017)
- Protocol: HTTP/1.0-1.1 over TCP 8080 (Ares README default port, cleartext)
- Standards: T1203 Exploitation for Client Execution (attack.mitre.org/techniques/T1203/, fetched 2026-12-02; the dataset label); T1071.001 Application Layer Protocol: Web Protocols (fetched 2026-12-02); no CVE; CAPEC none found
- Method: Ares source at commit 886afe27daac7ef5d1b269eb6dc93b639b6cd2cd (2017-12-07, master): server/ares.py ("Server: Ares" after_request header), server/api/__init__.py, agent/agent.py, agent/template_config.py; README "./ares.py runserver -h 0.0.0.0 -p 8080 --threaded" → the real Flask server (requirements.txt versions) and the real agent, unmodified except: config.py written from template_config.py as builder.py does (SERVER=http://victim:8080, HELLO_INTERVAL=1, IDLE_TIME=60, MAX_FAILED_CONNECTIONS=20, PERSIST=False); pyscreenshot.grab replaced by a stub returning a blank image (no display in the container); an operator script logs in to the web UI and queues commands (whoami, uname -a, screenshot, upload /etc/hostname).
- Traces: attack.pcap — agent POSTs /api/<user>_<MAC as decimal>/hello with JSON platform/hostname/username every second, replies carry "Server: Ares", command output POSTed to /api/<id>/report (form field output), 2 multipart uploads to /api/<id>/upload (field "uploaded"); rule 1091030 fires; rule 1091032 (hello beacon) fires; rule 1091033 fires
- Traces: benign.pcap — the same benign job-queue worker as lab 1091030.ares_c2; rules 1091030, 1091031, 1091032, 1091033 stay silent
- Generator: lab — a real implementation exists
- Server/client: victim built from python:2.7-slim + Flask 0.12.2 stack (Ares requirements.txt) + Ares 886afe27da server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 886afe27da agent
- Destination: labs/1091030.ares_c2-v2017 in the scratch rules repo (named by the caller); traces copied to examples/2026-12-02-attack-us26/lab/snort/
- Out of scope: the 2016 CherryPy version (lab 1091030.ares_c2), HTTPS, gunicorn deployment

## Log
- 2026-12-02: snort-rule-generator issue #91 T1203 2017 variant → attack.pcap, benign.pcap
