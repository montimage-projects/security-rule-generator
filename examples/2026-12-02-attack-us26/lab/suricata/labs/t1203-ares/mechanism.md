# Mechanism

Who is who:
- generator: the infected host running the Ares agent
- victim: the Ares C2 server (attack) or a plain REST API (benign)

The Ares agent polls its server: every 2 s it POSTs JSON with its platform, host name and user name to /api/<user>_<mac>/hello; the reply body is the next command. It runs the command and POSTs the output as a form field to /api/<uid>/report; files and screenshots go to /api/<uid>/upload as multipart. Every server reply carries Server: Ares.

```mermaid
sequenceDiagram
  participant G as generator (Ares agent)
  participant V as victim (Ares server)
  loop every 2 s
    G->>V: POST /api/root_NNNN/hello {platform, hostname, username}
    V-->>G: 200 Server: Ares, body = command
  end
  G->>V: POST /api/root_NNNN/report output=...
  G->>V: POST /api/root_NNNN/upload (multipart uploaded=)
```

## attack.pcap

45 s of the real agent with 5 queued commands.

```mermaid
flowchart LR
  A[agent] -->|hello polls, report, upload| S[Ares server]
  S -->|Server: Ares, commands| A
```

## benign.pcap

A python-requests client and a Flask API with similar endpoints.

```mermaid
flowchart LR
  C[REST client] -->|heartbeat x12, report, upload, GET| F[Flask API]
```

## References
- T1203 Exploitation for Client Execution: https://attack.mitre.org/techniques/T1203/
- T1071.001 Web Protocols: https://attack.mitre.org/techniques/T1071/001/
- Ares: https://github.com/sweetsoftware/Ares (agent/agent.py, server/ares.py, server/api/__init__.py)
