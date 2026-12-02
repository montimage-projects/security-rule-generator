# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:53Z; regenerate with: cyberlab doc <lab> benign.pcap -->

A build worker polling a job-queue API on 8080 (GET /api/pop?queue=..&worker=.., POST /api/report JSON, POST /api/upload field "file", POST /api/v1/agents/<id>/hello JSON), server "jobqueue/1.4"; rules 1091030, 1091031, 1091032, 1091033 stay silent.

| | |
|---|---|
| Mission | Produce Ares RAT (2016 version, CherryPy server) C2 traces and a benign job-queue API trace |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `1091030.ares_c2` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:38:28Z |
| Frames | 440 (ether, pcap) |
| Duration | 8.049641 seconds (first packet 2026-12-02 20:38:04.261249 UTC) |
| Size | 44811 bytes |
| SHA-256 | `fe67691849e865317feadc6114c0abf6ad6927d057af0ca3bcc17c2b2f365a0d` |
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
  n0 -- "220 frames" --> n1
  n1 -- "220 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `7e:74:c6:49:bf:f7` | `generator` (built from `generator-image/`) | 220 | 220 | Docker, while the lab ran |
| Server | `172.22.0.1` | `56:95:91:c6:37:ca` | `victim` (built from `victim-image/`) | 220 | 220 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (attack.mitre.org/techniques/T1203/, fetched 2026-12-02 |
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols (fetched 2026-12-02 |
| Other | — | the dataset label) |
| Other | — | the C2 channel itself) |
| Other | — | no CVE (Ares exploits nothing) |
| Other | — | CAPEC none found |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source at commit 65503b38406ed2b85b030a5421b2aa2feb64afc1 (2016-06-20, the last version with the keylogger and screenshot modules): server/server.py + conf/server.conf (CherryPy, "response.headers.server: Ares"), agent/python/agent.py + utils.py + modules/upload.py + modules/screenshot.py → the real server and the real agent, unmodified except: server listens on 0.0.0.0 instead of 127.0.0.1; agent SERVER_URL=http://victim:8080 and REQUEST_INTERVAL=1 s (default 10 s); PIL.ImageGrab (Windows-only) replaced by a stub returning a blank 320x200 image; an operator script logs in to the C2 web UI and queues commands (whoami, uname -a, screenshot, upload /etc/hostname). The keylogger module needs pyHook (Windows) and is not loaded by agent.py at this commit, so key logging is not exercised.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 8080 (Ares default port, cleartext)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091030, 1091031, 1091033; snort.sh probe http_inspect
- **Mission scope:** Ares Python RAT command-and-control over cleartext HTTP (TCP 8080), 2016 protocol (/api/pop, /api/report, /api/upload), for Snort 3 rules sids 1091030, 1091031, 1091033 (issue #91, T1203 "Botnet attack", tool "Ares, Screenshot and key logging")
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1203 → attack.pcap, benign.pcap

### Exchange

30 of 440 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 60506 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /api/status HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.000 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.000 s TCP HTTP/1.0 200 OK
  p1-->>p0: [12] 0.000 s TCP HTTP/1.0 200 OK
  p1-->>p0: [14] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [16] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [18] 0.001 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [23] 0.002 s TCP 60516 → 8080 [SYN]
  p0->>p1: [26] 0.002 s HTTP GET / HTTP/1.1
  p1-->>p0: [28] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [30] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [34] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [36] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [38] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [40] 0.002 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [45] 0.004 s TCP 60524 → 8080 [SYN]
  p0->>p1: [48] 0.004 s HTTP GET /api/pop?queue=builds#amp;worker=build-01 HTTP/1.1
  p1-->>p0: [50] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [52] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [54] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [58] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [60] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [62] 0.004 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [67] 0.005 s TCP 60532 → 8080 [SYN]
  p0->>p1: [70] 0.005 s HTTP/JSON POST /api/report HTTP/1.1 , JSON (application/…
  p1-->>p0: [72] 0.005 s TCP HTTP/1.0 200 OK
  Note over p0,p1: 410 more frame(s) not drawn, 260 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8"]
  y-axis "frames"
  bar [88, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 400
  "HTTP/JSON" : 28
  "HTTP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:440 bytes:37747
  ip                                     frames:440 bytes:37747
    tcp                                  frames:440 bytes:37747
      http                               frames:40 bytes:8154
        json                             frames:28 bytes:4835
          tcp.segments                   frames:19 bytes:1897
        data-text-lines                  frames:1 bytes:101
          tcp.segments                   frames:1 bytes:101
        mime_multipart                   frames:1 bytes:768
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               220 18 kB         220 19 kB         440 37 kB         0.000000000         8.0496
```

Packets (first 40 of 440) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 60506 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760929659 TSecr=0 WS=128
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 60506 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077266298 TSecr=2760929659 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760929659 TSecr=4077266298
    4   0.000070   172.22.0.2 → 172.22.0.1   HTTP 218 GET /api/status HTTP/1.1 
    5   0.000075   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 60506 [ACK] Seq=1 Ack=153 Win=65024 Len=0 TSval=4077266298 TSecr=2760929659
    6   0.000376   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.000408   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=18 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
    8   0.000438   172.22.0.1 → 172.22.0.2   TCP 102 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.000447   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=54 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   10   0.000477   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   11   0.000484   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=91 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   12   0.000496   172.22.0.1 → 172.22.0.2   TCP 98 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   13   0.000503   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=123 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   14   0.000515   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   15   0.000522   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=143 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   16   0.000532   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   17   0.000539   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=145 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   18   0.000549   172.22.0.1 → 172.22.0.2   HTTP/JSON 101 HTTP/1.0 200 OK , JSON (application/json)
   19   0.000555   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [ACK] Seq=153 Ack=180 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   20   0.000589   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 60506 [FIN, ACK] Seq=180 Ack=153 Win=65024 Len=0 TSval=4077266299 TSecr=2760929660
   21   0.000944   172.22.0.2 → 172.22.0.1   TCP 66 60506 → 8080 [FIN, ACK] Seq=153 Ack=181 Win=64256 Len=0 TSval=2760929660 TSecr=4077266299
   22   0.000954   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 60506 [ACK] Seq=181 Ack=154 Win=65024 Len=0 TSval=4077266299 TSecr=2760929660
   23   0.002049   172.22.0.2 → 172.22.0.1   TCP 74 60516 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760929661 TSecr=0 WS=128
   24   0.002061   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 60516 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077266300 TSecr=2760929661 WS=128
   25   0.002072   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760929661 TSecr=4077266300
   26   0.002091   172.22.0.2 → 172.22.0.1   HTTP 280 GET / HTTP/1.1 
   27   0.002095   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 60516 [ACK] Seq=1 Ack=215 Win=65024 Len=0 TSval=4077266300 TSecr=2760929661
   28   0.002248   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   29   0.002261   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=18 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   30   0.002278   172.22.0.1 → 172.22.0.2   TCP 102 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   0.002285   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=54 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   32   0.002308   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   33   0.002314   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=91 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   34   0.002325   172.22.0.1 → 172.22.0.2   TCP 91 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   35   0.002332   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=116 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   36   0.002342   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   37   0.002349   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=136 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   38   0.002359   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   39   0.002366   172.22.0.2 → 172.22.0.1   TCP 66 60516 → 8080 [ACK] Seq=215 Ack=138 Win=64256 Len=0 TSval=2760929662 TSecr=4077266301
   40   0.002375   172.22.0.1 → 172.22.0.2   HTTP 101 HTTP/1.0 200 OK  (text/html)
… 400 more
```

</details>

## Mechanism: Ares RAT command and control, 2016 version (CherryPy server)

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

### In this trace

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

### References

- [Ares at 65503b3840](https://github.com/sweetsoftware/Ares/tree/65503b38406ed2b85b030a5421b2aa2feb64afc1) — server/server.py, conf/server.conf, agent/python
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols (the C2 channel)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/api/pop?\"", "min": 5, "claim": "near miss: job-queue polling on /api/pop"},
  {"filter": "http.request.uri == \"/api/upload\"", "min": 1, "claim": "near miss: multipart upload to /api/upload"},
  {"filter": "http.server == \"Ares\" || http.request.uri contains \"botid=\" || mime_multipart.header.content-disposition contains \"uploaded\"", "max": 0, "claim": "no Ares marker"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 440 frames (1..20000)
- PASS 'http.request' matches 20 frame(s), expected 15..∞
- PASS 'http' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/api/pop?"' matches 8 frame(s), expected 5..∞ [claim: near miss: job-queue polling on /api/pop]
- PASS 'http.request.uri == "/api/upload"' matches 1 frame(s), expected 1..∞ [claim: near miss: multipart upload to /api/upload]
- PASS 'http.server == "Ares" || http.request.uri contains "botid=" || mime_multipart.header.content-disposition contains "uploaded"' matches 0 frame(s), expected 0..0 [claim: no Ares marker]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real implementation exists and its request framing (python-requests) matters for the http buffers
- **Server/client:** victim built from python:2.7-slim + CherryPy 8.9.1 + Ares 65503b3840 server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 65503b3840 agent
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-generator:latest` | `sha256:13333db2ebe5` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-victim:latest` | `sha256:56faeefa624d` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:2.7-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `9afa88ea7c61ca1f…` | same |
| [`gen/benign_client.py`](../gen/benign_client.py) | `f2a92ef29a2e6978…` | same |
| [`gen/run.py`](../gen/run.py) | `ea0c7c5ae80ee462…` | same |
| [`gen/run_agent.py`](../gen/run_agent.py) | `de3085d7c998f9da…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `9b4636b2a2931ad0…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `76d0d6ae41774a0d…` | same |
| [`victim-image/benign_api.py`](../victim-image/benign_api.py) | `a1b5657cd6547352…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091030.ares_c2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
