# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:33:44Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Python-requests 2.18.4 JSON heartbeats every 2 s, /api/v1/report and /api/v1/upload posts to a plain Flask API; rules 1092020 and 1092021 stay silent.

| | |
|---|---|
| Mission | Traces of the Ares botnet agent talking to its C2 server (hello polling, command output, screenshot attempt, upload) and of a benign python-requests REST client, for Suricata rules 1092020 and 1092021 |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `t1203-ares` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:33:41Z |
| Frames | 350 (ether, pcap) |
| Duration | 24.125446 seconds (first packet 2026-12-02 20:32:57.700733 UTC) |
| Size | 36339 bytes |
| SHA-256 | `cc31a5b7bc6e39e5b3728c6d4608818d13606e74d43b56f08cc3992f7307f7b3` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "175 frames" --> n1
  n1 -- "175 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `aa:e6:18:ae:0d:63` | `generator` (built from `generator-image/`) | 175 | 175 | Docker, while the lab ran |
| Server | `172.22.0.1` | `96:3d:0c:24:3b:34` | `victim` (built from `victim-image/`) | 175 | 175 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (https://attack.mitre.org/techniques/T1203/, fetched 2026-12-02 |
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols (https://attack.mitre.org/techniques/T1071/001/, fetched 2026-12-02 |
| Other | — | the label the task gives this capture) |
| Other | — | the C2 channel the rules see) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source at commit 886afe2: agent/agent.py (server_hello POST /api/<uid>/hello with JSON platform/hostname/username, send_output POST /report, upload POST /upload; uid = username + "_" + uuid.getnode()), server/ares.py (Server: Ares header), server/api/__init__.py → the lab runs the real agent and server; seed.py queues the commands an operator would type

## What it contains

- **Protocol:** HTTP over TCP 8080 (Ares agent config default port)
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** Ares botnet C2 over HTTP (sweetsoftware/Ares), for Suricata C2 rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, benign.pcap

### Exchange

30 of 350 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 41140 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP/JSON POST /api/v1/devices/sensor-42/heartbeat HTTP/1…
  p1-->>p0: [6] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.005 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.005 s TCP HTTP/1.0 200 OK
  p1-->>p0: [12] 0.005 s TCP HTTP/1.0 200 OK
  p1-->>p0: [14] 0.005 s TCP HTTP/1.0 200 OK
  p1-->>p0: [16] 0.005 s TCP HTTP/1.0 200 OK
  p1-->>p0: [18] 0.005 s TCP 8080 → 41140 [PSH, ACK]
  p1-->>p0: [20] 0.005 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [25] 2.014 s TCP 41146 → 8080 [SYN]
  p0->>p1: [28] 2.014 s HTTP/JSON POST /api/v1/devices/sensor-42/heartbeat HTTP/…
  p1-->>p0: [30] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [34] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [36] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [38] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [40] 2.016 s TCP HTTP/1.0 200 OK
  p1-->>p0: [42] 2.017 s TCP 8080 → 41146 [PSH, ACK]
  p1-->>p0: [44] 2.018 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [49] 4.023 s TCP 41160 → 8080 [SYN]
  p0->>p1: [52] 4.024 s HTTP/JSON POST /api/v1/devices/sensor-42/heartbeat HTTP/…
  p1-->>p0: [54] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [58] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [60] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [62] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [64] 4.026 s TCP HTTP/1.0 200 OK
  p1-->>p0: [66] 4.026 s TCP 8080 → 41160 [PSH, ACK]
  p1-->>p0: [68] 4.026 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  Note over p0,p1: 320 more frame(s) not drawn, 205 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24"]
  y-axis "frames"
  bar [24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 18, 0, 24, 0, 24, 0, 24, 0, 24, 0, 68]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 320
  "HTTP/JSON" : 26
  "HTTP" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:350 bytes:30715
  ip                                     frames:350 bytes:30715
    tcp                                  frames:350 bytes:30715
      http                               frames:30 bytes:6396
        json                             frames:26 bytes:5318
          tcp.segments                   frames:14 bytes:938
        urlencoded-form                  frames:1 bytes:308
        tcp.segments                     frames:1 bytes:68
        mime_multipart                   frames:1 bytes:482
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               175 14 kB         175 16 kB         350 30 kB         0.000000000        24.1254
```

Packets (first 40 of 350) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 41140 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760623099 TSecr=0 WS=128
    2   0.000032   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 41140 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076959738 TSecr=2760623099 WS=128
    3   0.000054   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760623099 TSecr=4076959738
    4   0.000121   172.22.0.2 → 172.22.0.1   HTTP/JSON 365 POST /api/v1/devices/sensor-42/heartbeat HTTP/1.1 , JSON (application/json)
    5   0.000132   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 41140 [ACK] Seq=1 Ack=300 Win=64896 Len=0 TSval=4076959738 TSecr=2760623099
    6   0.004496   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.004560   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=18 Win=64256 Len=0 TSval=2760623103 TSecr=4076959742
    8   0.004593   172.22.0.1 → 172.22.0.2   TCP 98 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.004628   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=50 Win=64256 Len=0 TSval=2760623103 TSecr=4076959742
   10   0.004653   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   11   0.004660   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=70 Win=64256 Len=0 TSval=2760623103 TSecr=4076959742
   12   0.004759   172.22.0.1 → 172.22.0.2   TCP 105 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   13   0.004834   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=109 Win=64256 Len=0 TSval=2760623104 TSecr=4076959743
   14   0.004898   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   15   0.004919   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=146 Win=64256 Len=0 TSval=2760623104 TSecr=4076959743
   16   0.004952   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   17   0.004971   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=148 Win=64256 Len=0 TSval=2760623104 TSecr=4076959743
   18   0.004999   172.22.0.1 → 172.22.0.2   TCP 122 8080 → 41140 [PSH, ACK] Seq=148 Ack=300 Win=64896 Len=56 TSval=4076959743 TSecr=2760623104 [TCP segment of a reassembled PDU]
   19   0.005012   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=204 Win=64256 Len=0 TSval=2760623104 TSecr=4076959743
   20   0.005031   172.22.0.1 → 172.22.0.2   HTTP/JSON 67 HTTP/1.0 200 OK , JSON (application/json)
   21   0.005038   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [ACK] Seq=300 Ack=205 Win=64256 Len=0 TSval=2760623104 TSecr=4076959743
   22   0.005141   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 41140 [FIN, ACK] Seq=205 Ack=300 Win=64896 Len=0 TSval=4076959743 TSecr=2760623104
   23   0.009656   172.22.0.2 → 172.22.0.1   TCP 66 41140 → 8080 [FIN, ACK] Seq=300 Ack=206 Win=64256 Len=0 TSval=2760623108 TSecr=4076959743
   24   0.009688   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 41140 [ACK] Seq=206 Ack=301 Win=64896 Len=0 TSval=4076959747 TSecr=2760623108
   25   2.013907   172.22.0.2 → 172.22.0.1   TCP 74 41146 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760625113 TSecr=0 WS=128
   26   2.013943   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 41146 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076961752 TSecr=2760625113 WS=128
   27   2.013974   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760625113 TSecr=4076961752
   28   2.014032   172.22.0.2 → 172.22.0.1   HTTP/JSON 365 POST /api/v1/devices/sensor-42/heartbeat HTTP/1.1 , JSON (application/json)
   29   2.014039   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 41146 [ACK] Seq=1 Ack=300 Win=64896 Len=0 TSval=4076961752 TSecr=2760625113
   30   2.015636   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   2.015676   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=300 Ack=18 Win=64256 Len=0 TSval=2760625114 TSecr=4076961753
   32   2.016049   172.22.0.1 → 172.22.0.2   TCP 98 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   33   2.016075   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=300 Ack=50 Win=64256 Len=0 TSval=2760625115 TSecr=4076961754
   34   2.016169   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   35   2.016183   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=300 Ack=70 Win=64256 Len=0 TSval=2760625115 TSecr=4076961754
   36   2.016248   172.22.0.1 → 172.22.0.2   TCP 105 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   37   2.016259   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=300 Ack=109 Win=64256 Len=0 TSval=2760625115 TSecr=4076961754
   38   2.016326   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   39   2.016338   172.22.0.2 → 172.22.0.1   TCP 66 41146 → 8080 [ACK] Seq=300 Ack=146 Win=64256 Len=0 TSval=2760625115 TSecr=4076961754
   40   2.016405   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
… 310 more
```

</details>

## Mechanism: Mechanism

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

### In this trace

A python-requests client and a Flask API with similar endpoints.

```mermaid
flowchart LR
  C[REST client] -->|heartbeat x12, report, upload, GET| F[Flask API]
```

### References

- T1203 Exploitation for Client Execution: https://attack.mitre.org/techniques/T1203/
- T1071.001 Web Protocols: https://attack.mitre.org/techniques/T1071/001/
- Ares: https://github.com/sweetsoftware/Ares (agent/agent.py, server/ares.py, server/api/__init__.py)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.user_agent contains \"python-requests/2.18.4\"", "min": 15, "claim": "same client library as the agent"},
  {"filter": "http.request.uri contains \"/report\" || http.request.uri contains \"/upload\"", "min": 2, "claim": "look-alike REST paths"},
  {"filter": "http.server == \"Ares\"", "max": 0},
  {"filter": "http.response.code == 200", "min": 15}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 350 frames (1..10000)
- PASS 'http.request' matches 15 frame(s), expected 15..∞
- PASS 'http' matches 30 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.user_agent contains "python-requests/2.18.4"' matches 15 frame(s), expected 15..∞ [claim: same client library as the agent]
- PASS 'http.request.uri contains "/report" || http.request.uri contains "/upload"' matches 2 frame(s), expected 2..∞ [claim: look-alike REST paths]
- PASS 'http.server == "Ares"' matches 0 frame(s), expected 0..0
- PASS 'http.response.code == 200' matches 15 frame(s), expected 15..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real Ares agent and server (real request format, polling timing and server headers)
- **Server/client:** victim python:2.7.18-slim + Ares server (Flask 0.12.2, Werkzeug 0.12.2) or benign.py on the same stack; generator python:2.7.18-slim + Ares agent (requests 2.18.4) or benign_client.py
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /opt/gen.sh` |
| victim | built from `victim-image/Dockerfile` | `sh /srv/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1203-ares-victim:latest` | `sha256:0db7a6dd7003` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1203-ares-generator:latest` | `sha256:f4d32482b9b5` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:2.7.18-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `71a6b8451966ed3f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `182b79f5231318cb…` | same |
| [`generator-image/benign_client.py`](../generator-image/benign_client.py) | `cce94cef3dce4d4f…` | same |
| [`generator-image/gen.sh`](../generator-image/gen.sh) | `e4e94583b5d7b0b2…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `ee9da00df033cbff…` | same |
| [`victim-image/benign.py`](../victim-image/benign.py) | `a5ffabfed3b960c4…` | same |
| [`victim-image/run_server.py`](../victim-image/run_server.py) | `3f190da69af82342…` | same |
| [`victim-image/seed.py`](../victim-image/seed.py) | `63f37091a3cc2e62…` | same |
| [`victim-image/start.sh`](../victim-image/start.sh) | `84e82a47346d0f86…` | same |

Generator output (last 8 lines of [`benign.generator.log`](benign.generator.log)):

```text
{
  "items": [
    1, 
    2, 
    3
  ]
}
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1203-ares`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
