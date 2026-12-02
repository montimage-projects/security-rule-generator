# Mechanism: Ares RAT command and control, 2016 version (CherryPy server)

**Who is who:** the attacker side is split: the lab `generator` runs the Ares agent (the compromised host) and an operator script; the `victim` service runs the Ares C2 server (attack) or a benign job-queue API (benign), both on port 8080. In this mission the generator is the infected client and the victim service is the C2 server. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as Agent + operator (generator)
  participant C as Ares C2 server (victim service)
  G->>C: operator logs in, queues commands
  loop every second
    G->>C: GET /api/pop?botid=..&sysinfo=..
    C-->>G: next command, Server: Ares
  end
  G->>C: POST /api/report botid, output
  G->>C: POST /api/upload, part uploaded (screenshot)
```

Ares 2016 (commit 65503b3840) is a Python RAT: the agent polls the C2 with GET /api/pop, runs the returned command, posts the output to /api/report and files (screenshots) to /api/upload; the CherryPy server names itself "Ares" in every reply (conf/server.conf). The lab runs the real server and agent; changes: the server listens on 0.0.0.0, the agent polls every 1 s, and the Windows-only screen grab returns a blank image.

## attack.pcap

```mermaid
sequenceDiagram
  participant G as Agent + operator
  participant C as C2 server
  loop 20 polls
    G->>C: GET /api/pop?botid=..
    C-->>G: command or empty, Server: Ares
  end
  G->>C: 3 reports, 2 uploads
```

Real capture. Rules 1091030, 1091031 and 1091033 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant W as Build worker (generator)
  participant Q as Job-queue API (victim service)
  loop 8 times
    W->>Q: GET /api/pop?queue=builds
    W->>Q: POST /api/report JSON
  end
  W->>Q: POST /api/upload, part file
```

Real capture. Rules 1091030-1091033 stay silent.

## References
- [Ares at 65503b3840](https://github.com/sweetsoftware/Ares/tree/65503b38406ed2b85b030a5421b2aa2feb64afc1) — server/server.py, conf/server.conf, agent/python
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols (the C2 channel)
