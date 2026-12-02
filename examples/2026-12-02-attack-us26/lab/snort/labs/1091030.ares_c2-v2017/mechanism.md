# Mechanism: Ares RAT command and control, 2017 version (Flask server)

**Who is who:** the lab `generator` runs the Ares agent (the compromised host) and an operator script; the `victim` service runs the Ares Flask C2 server (attack) or a benign job-queue API (benign), on port 8080. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as Agent + operator (generator)
  participant C as Ares C2 server (victim service)
  G->>C: operator logs in, queues commands
  loop every second
    G->>C: POST /api/<user>_<mac>/hello JSON platform, hostname, username
    C-->>G: next command, Server: Ares
  end
  G->>C: POST /api/<id>/report output
  G->>C: POST /api/<id>/upload, part uploaded
```

Ares 2017 (commit 886afe27da) rewrote the protocol: the agent POSTs JSON to /api/<agent id>/hello, posts output to /api/<id>/report and files to /api/<id>/upload; ares.py sets "Server: Ares" on every response. The lab runs the real server (requirements.txt versions) and agent; config.py is generated as builder.py does, and pyscreenshot is stubbed (no display).

## attack.pcap

```mermaid
sequenceDiagram
  participant G as Agent + operator
  participant C as C2 server
  loop about 36 beacons
    G->>C: POST /api/<id>/hello
    C-->>G: Server: Ares
  end
  G->>C: reports and 2 uploads
```

Real capture. Rules 1091030, 1091032 and 1091033 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant W as Build worker (generator)
  participant Q as Job-queue API (victim service)
  W->>Q: GET /api/pop, POST /api/report JSON, POST /api/upload
  W->>Q: POST /api/v1/agents/build-01/hello JSON
```

Real capture. Rules 1091030-1091033 stay silent.

## References
- [Ares at 886afe27da](https://github.com/sweetsoftware/Ares/tree/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd) — server/ares.py, server/api, agent/agent.py
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols
