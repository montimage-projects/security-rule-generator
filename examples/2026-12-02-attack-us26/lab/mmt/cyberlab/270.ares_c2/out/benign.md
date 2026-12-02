# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:43:34Z; regenerate with: cyberlab doc <lab> benign.pcap -->

The same python-requests library against a REST API that says Server: nginx: device status posts, item listing, a multipart upload, /api/team_42/report and /api/alice_smith/hello; rules 270 and 271 stay silent.

| | |
|---|---|
| Mission | Ares botnet agent-to-C2 HTTP traffic (hellos, command output, screenshot upload), and a normal REST client on the same port, for MMT rules 270 and 271 |
| Standards | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1113](https://attack.mitre.org/techniques/T1113/), [T1041](https://attack.mitre.org/techniques/T1041/), [T1203](https://attack.mitre.org/techniques/T1203/) |
| Lab | `270.ares_c2` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:43:32Z |
| Frames | 198 (ether, pcap) |
| Duration | 6.049353 seconds (first packet 2026-12-02 20:43:10.051528 UTC) |
| Size | 21919 bytes |
| SHA-256 | `ff73e68002ac9e13fb57c001c273419bbc553bb6b24cb58c3180dff483829c3e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>python:3.12-slim"]
  end
  n0 -- "99 frames" --> n1
  n1 -- "99 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `6a:b4:da:e4:f0:d3` | `generator` (built from `generator-image/`) | 99 | 99 | Docker, while the lab ran |
| Server | `172.22.0.1` | `0e:ac:82:70:9b:e9` | `victim` (`python:3.12-slim`) | 99 | 99 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols |
| ATT&CK technique | [T1113](https://attack.mitre.org/techniques/T1113/) | Screen Capture |
| ATT&CK technique | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (the dataset's label) (attack.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source (https://github.com/sweetsoftware/Ares: agent/agent.py run loop, server_hello, send_output, upload, screenshot; server/api/__init__.py routes; server/ares.py Server header; requirements.txt requests 2.18.4, Werkzeug 0.12.2) → the server emulates the three agent routes and the header, the agent emulates the request sequence on python-requests 2.18.4. Departure: emulators (the real server needs an admin session to queue commands; the real agent executes commands and takes real screenshots, which safety.md forbids)

## What it contains

- **Protocol:** HTTP/1.0 responses and HTTP/1.1 requests over TCP 8080 (Ares README: runserver -p 8080)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 270 (agent requests) and 271 (C2 responses), probe_attrs.sh on tcp.p_payload http.uri http.server
- **Mission scope:** Ares (sweetsoftware/Ares, Dec 2017) agent/C2 HTTP exchange on TCP 8080, for mmt-security C2 rules (issue #91, T1203 labelled, C2 over web protocols)
- **Requested:** 2026-12-02: issue #91 T1203 Ares C2 rules 270/271 need agent/C2 traces → attack.pcap, benign.pcap

### Exchange

30 of 198 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 54532 → 8080 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /api/v1/devices/42/status HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP/JSON POST /api/v1/devices/42/status HTTP/1.1 , JSON …
  p1-->>p0: [8] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.001 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [15] 0.003 s TCP 54548 → 8080 [SYN]
  p0->>p1: [18] 0.003 s HTTP GET /api/v1/items?page=0 HTTP/1.1
  p1-->>p0: [20] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [22] 0.004 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [27] 1.007 s TCP 54564 → 8080 [SYN]
  p0->>p1: [30] 1.007 s TCP POST /api/v1/devices/42/status HTTP/1.1
  p0->>p1: [32] 1.007 s HTTP/JSON POST /api/v1/devices/42/status HTTP/1.1 , JSON…
  p1-->>p0: [34] 1.008 s TCP HTTP/1.0 200 OK
  p1-->>p0: [36] 1.008 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [41] 1.010 s TCP 54574 → 8080 [SYN]
  p0->>p1: [44] 1.010 s HTTP GET /api/v1/items?page=1 HTTP/1.1
  p1-->>p0: [46] 1.010 s TCP HTTP/1.0 200 OK
  p1-->>p0: [48] 1.010 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [53] 2.014 s TCP 54586 → 8080 [SYN]
  p0->>p1: [56] 2.014 s TCP POST /api/v1/devices/42/status HTTP/1.1
  p0->>p1: [58] 2.014 s HTTP/JSON POST /api/v1/devices/42/status HTTP/1.1 , JSON…
  p1-->>p0: [60] 2.015 s TCP HTTP/1.0 200 OK
  p1-->>p0: [62] 2.015 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [67] 2.017 s TCP 54590 → 8080 [SYN]
  p0->>p1: [70] 2.017 s HTTP GET /api/v1/items?page=2 HTTP/1.1
  p1-->>p0: [72] 2.018 s TCP HTTP/1.0 200 OK
  p1-->>p0: [74] 2.018 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [79] 3.021 s TCP 54604 → 8080 [SYN]
  p0->>p1: [82] 3.021 s TCP POST /api/v1/devices/42/status HTTP/1.1
  p0->>p1: [84] 3.021 s HTTP/JSON POST /api/v1/devices/42/status HTTP/1.1 , JSON…
  Note over p0,p1: 168 more frame(s) not drawn, 129 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [26, 0, 26, 0, 26, 0, 26, 0, 26, 0, 26, 0, 42]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 168
  "HTTP/JSON" : 22
  "HTTP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:198 bytes:18727
  ip                                     frames:198 bytes:18727
    tcp                                  frames:198 bytes:18727
      http                               frames:30 bytes:3533
        json                             frames:22 bytes:1849
          tcp.segments                   frames:22 bytes:1849
        urlencoded-form                  frames:1 bytes:86
          tcp.segments                   frames:1 bytes:86
        mime_multipart                   frames:1 bytes:236
          tcp.segments                   frames:1 bytes:236
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                99 8727 bytes      99 10 kB         198 18 kB         0.000000000         6.0494
```

Packets (first 40 of 198) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 54532 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761235450 TSecr=0 WS=128
    2   0.000023   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 54532 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077572089 TSecr=2761235450 WS=128
    3   0.000046   172.22.0.2 → 172.22.0.1   TCP 66 54532 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761235450 TSecr=4077572089
    4   0.000109   172.22.0.2 → 172.22.0.1   TCP 285 POST /api/v1/devices/42/status HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000117   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54532 [ACK] Seq=1 Ack=220 Win=65024 Len=0 TSval=4077572089 TSecr=2761235450
    6   0.000148   172.22.0.2 → 172.22.0.1   HTTP/JSON 92 POST /api/v1/devices/42/status HTTP/1.1 , JSON (application/json)
    7   0.000153   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54532 [ACK] Seq=1 Ack=246 Win=65024 Len=0 TSval=4077572089 TSecr=2761235450
    8   0.001084   172.22.0.1 → 172.22.0.2   TCP 189 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.001120   172.22.0.2 → 172.22.0.1   TCP 66 54532 → 8080 [ACK] Seq=246 Ack=124 Win=64256 Len=0 TSval=2761235451 TSecr=4077572090
   10   0.001149   172.22.0.1 → 172.22.0.2   HTTP/JSON 78 HTTP/1.0 200 OK , JSON (application/json)
   11   0.001160   172.22.0.2 → 172.22.0.1   TCP 66 54532 → 8080 [ACK] Seq=246 Ack=136 Win=64256 Len=0 TSval=2761235451 TSecr=4077572090
   12   0.001203   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54532 [FIN, ACK] Seq=136 Ack=246 Win=65024 Len=0 TSval=4077572090 TSecr=2761235451
   13   0.001711   172.22.0.2 → 172.22.0.1   TCP 66 54532 → 8080 [FIN, ACK] Seq=246 Ack=137 Win=64256 Len=0 TSval=2761235451 TSecr=4077572090
   14   0.001730   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54532 [ACK] Seq=137 Ack=247 Win=65024 Len=0 TSval=4077572090 TSecr=2761235451
   15   0.002911   172.22.0.2 → 172.22.0.1   TCP 74 54548 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761235453 TSecr=0 WS=128
   16   0.002930   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 54548 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077572092 TSecr=2761235453 WS=128
   17   0.002949   172.22.0.2 → 172.22.0.1   TCP 66 54548 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761235453 TSecr=4077572092
   18   0.002988   172.22.0.2 → 172.22.0.1   HTTP 227 GET /api/v1/items?page=0 HTTP/1.1 
   19   0.002995   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54548 [ACK] Seq=1 Ack=162 Win=65024 Len=0 TSval=4077572092 TSecr=2761235453
   20   0.003532   172.22.0.1 → 172.22.0.2   TCP 189 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   21   0.003559   172.22.0.2 → 172.22.0.1   TCP 66 54548 → 8080 [ACK] Seq=162 Ack=124 Win=64256 Len=0 TSval=2761235453 TSecr=4077572092
   22   0.003582   172.22.0.1 → 172.22.0.2   HTTP/JSON 86 HTTP/1.0 200 OK , JSON (application/json)
   23   0.003591   172.22.0.2 → 172.22.0.1   TCP 66 54548 → 8080 [ACK] Seq=162 Ack=144 Win=64256 Len=0 TSval=2761235453 TSecr=4077572092
   24   0.003627   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54548 [FIN, ACK] Seq=144 Ack=162 Win=65024 Len=0 TSval=4077572092 TSecr=2761235453
   25   0.004133   172.22.0.2 → 172.22.0.1   TCP 66 54548 → 8080 [FIN, ACK] Seq=162 Ack=145 Win=64256 Len=0 TSval=2761235454 TSecr=4077572092
   26   0.004148   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54548 [ACK] Seq=145 Ack=163 Win=65024 Len=0 TSval=4077572093 TSecr=2761235454
   27   1.006803   172.22.0.2 → 172.22.0.1   TCP 74 54564 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761236456 TSecr=0 WS=128
   28   1.006828   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 54564 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077573095 TSecr=2761236456 WS=128
   29   1.006853   172.22.0.2 → 172.22.0.1   TCP 66 54564 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761236456 TSecr=4077573095
   30   1.006907   172.22.0.2 → 172.22.0.1   TCP 285 POST /api/v1/devices/42/status HTTP/1.1  [TCP segment of a reassembled PDU]
   31   1.006915   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54564 [ACK] Seq=1 Ack=220 Win=65024 Len=0 TSval=4077573096 TSecr=2761236457
   32   1.006943   172.22.0.2 → 172.22.0.1   HTTP/JSON 92 POST /api/v1/devices/42/status HTTP/1.1 , JSON (application/json)
   33   1.006949   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54564 [ACK] Seq=1 Ack=246 Win=65024 Len=0 TSval=4077573096 TSecr=2761236457
   34   1.007515   172.22.0.1 → 172.22.0.2   TCP 189 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   35   1.007542   172.22.0.2 → 172.22.0.1   TCP 66 54564 → 8080 [ACK] Seq=246 Ack=124 Win=64256 Len=0 TSval=2761236457 TSecr=4077573096
   36   1.007566   172.22.0.1 → 172.22.0.2   HTTP/JSON 78 HTTP/1.0 200 OK , JSON (application/json)
   37   1.007576   172.22.0.2 → 172.22.0.1   TCP 66 54564 → 8080 [ACK] Seq=246 Ack=136 Win=64256 Len=0 TSval=2761236457 TSecr=4077573096
   38   1.007611   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54564 [FIN, ACK] Seq=136 Ack=246 Win=65024 Len=0 TSval=4077573096 TSecr=2761236457
   39   1.008178   172.22.0.2 → 172.22.0.1   TCP 66 54564 → 8080 [FIN, ACK] Seq=246 Ack=137 Win=64256 Len=0 TSval=2761236458 TSecr=4077573096
   40   1.008196   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 54564 [ACK] Seq=137 Ack=247 Win=65024 Len=0 TSval=4077573097 TSecr=2761236458
… 158 more
```

</details>

## Mechanism: Ares botnet command and control over HTTP (T1071.001; the dataset labels the capture T1203)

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

### In this trace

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

### References

- [Ares agent.py](https://github.com/sweetsoftware/Ares/blob/master/agent/agent.py) — uid, hello, report, upload, screenshot
- [Ares server API](https://github.com/sweetsoftware/Ares/blob/master/server/api/__init__.py) — the agent routes
- [Ares server ares.py](https://github.com/sweetsoftware/Ares/blob/master/server/ares.py) — the Server: Ares header
- [MITRE ATT&CK T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) — C2 over HTTP
- [MITRE ATT&CK T1113 Screen Capture](https://attack.mitre.org/techniques/T1113/) — the screenshot command
- [MITRE ATT&CK T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) — uploads over the C2 channel
- [MITRE ATT&CK T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) — the dataset's label for this capture

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 12},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.server == \"Ares\"", "max": 0, "claim": "no Ares server header"},
  {"filter": "http.request.uri matches \"^/api/[^/]+_[0-9]{8,}/(hello|report|upload)\"", "max": 0, "claim": "no Ares agent path"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 198 frames (1..10000)
- PASS 'http.request' matches 15 frame(s), expected 12..∞
- PASS 'http' matches 30 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.server == "Ares"' matches 0 frame(s), expected 0..0 [claim: no Ares server header]
- PASS 'http.request.uri matches "^/api/[^/]+_[0-9]{8,}/(hello|report|upload)"' matches 0 frame(s), expected 0..0 [claim: no Ares agent path]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real python-requests framing and a real HTTP server; the request sequence follows the agent source
- **Server/client:** python:3.12-slim victim running ares_server.py (stdlib); python:3.6-slim + requests 2.18.4 generator running ares_agent.py / rest_client.py
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh -c sleep 3; if [ "$$MODE" = attack ]; then python /lab/ares_agent.py http://victim:8080 12; else python /lab/rest_client.py http://victim:8080; fi` |
| victim | `python:3.12-slim` | `python /lab/ares_server.py 8080` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `cyberlab-270-ares-c2-generator:latest` | `sha256:62d8d1bae59c` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.6-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`ares_agent.py`](../ares_agent.py) | `eb6dd22ccc11252d…` | same |
| [`ares_server.py`](../ares_server.py) | `cd9bff0fbb398a12…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a30cdbea25ebdf1a…` | same |
| [`rest_client.py`](../rest_client.py) | `25f1fa468cd1428e…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `7000ccbdceeeed29…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
rest client done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`270.ares_c2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
