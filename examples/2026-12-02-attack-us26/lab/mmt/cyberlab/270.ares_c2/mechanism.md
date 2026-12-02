# Mechanism: Ares botnet command and control over HTTP (T1071.001; the dataset labels the capture T1203)

**Who is who:** the attacker's C2 server is the lab's `victim` service (ares_server.py on TCP 8080, emulating the Ares server routes); the infected host is the `generator` service (ares_agent.py on python-requests 2.18.4, emulating the Ares agent). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant B as Bot (generator, Ares agent emulator)
  participant C as C2 (victim, Ares server emulator)
  loop every 1 s when idle, 0.5 s when active
    B->>C: POST /api/user_node/hello with platform, hostname, username
    C->>B: 200, Server Ares, body = next command or empty
  end
  B->>C: POST /api/user_node/report with the command echo
  B->>C: POST /api/user_node/upload, multipart field uploaded, a png
  C->>B: 200, Server Ares
```

The Ares agent polls its server with an HTTP POST to /api/<uid>/hello, where uid is the user name, an underscore and uuid.getnode() (the MAC address as a decimal number, 8 to 15 digits). The reply body is the next command; the agent echoes it and its output to /report and sends files and screenshots to /upload. Every server response carries the header Server: Ares. What a detector keys on: the agent path shape (rule 270) and the server header (rule 271). This lab emulates both ends from the source with the same HTTP library version; no command runs and the screenshot is a generated 1x1 PNG.

## attack.pcap

```mermaid
sequenceDiagram
  participant B as Bot (generator)
  participant C as C2 (victim)
  loop 12 s of hellos
    B->>C: POST hello
    C->>B: empty, or screenshot on the 4th, or uname on the 7th
  end
  B->>C: report and upload after screenshot
  B->>C: two reports after uname
```

Expected verdicts: rule 270 fires on every agent request, rule 271 on every C2 response. Real capture of the emulators.

## benign.pcap

```mermaid
sequenceDiagram
  participant A as App (generator, python-requests)
  participant S as REST API (victim, Server nginx)
  loop 6 rounds, 1 s apart
    A->>S: POST device status, GET items
  end
  A->>S: POST team_42 report, alice_smith hello, multipart upload
```

Expected verdicts: rules 270 and 271 stay silent (no uid with 8+ digits, no Server: Ares). Real capture.

## References
- [Ares agent.py](https://github.com/sweetsoftware/Ares/blob/master/agent/agent.py) — uid, hello, report, upload, screenshot
- [Ares server API](https://github.com/sweetsoftware/Ares/blob/master/server/api/__init__.py) — the agent routes
- [Ares server ares.py](https://github.com/sweetsoftware/Ares/blob/master/server/ares.py) — the Server: Ares header
- [MITRE ATT&CK T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) — C2 over HTTP
- [MITRE ATT&CK T1113 Screen Capture](https://attack.mitre.org/techniques/T1113/) — the screenshot command
- [MITRE ATT&CK T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) — uploads over the C2 channel
- [MITRE ATT&CK T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) — the dataset's label for this capture
