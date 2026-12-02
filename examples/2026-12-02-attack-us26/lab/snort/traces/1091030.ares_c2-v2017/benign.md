# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:48Z; regenerate with: cyberlab doc <lab> benign.pcap -->

The same benign job-queue worker as lab 1091030.ares_c2; rules 1091030, 1091031, 1091032, 1091033 stay silent.

| | |
|---|---|
| Mission | Produce Ares RAT (2017 version, Flask server) C2 traces and a benign job-queue API trace |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `1091030.ares_c2-v2017` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:40:42Z |
| Frames | 438 (ether, pcap) |
| Duration | 8.063690 seconds (first packet 2026-12-02 20:40:17.756951 UTC) |
| Size | 44647 bytes |
| SHA-256 | `4598f9767ce5f96382f1cba99a32cf24cf87938ffca1aae9e89f8ee619dd0119` |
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
  n0 -- "219 frames" --> n1
  n1 -- "219 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `8e:e7:c3:08:ee:34` | `generator` (built from `generator-image/`) | 219 | 219 | Docker, while the lab ran |
| Server | `172.22.0.1` | `16:6b:a2:f1:fb:bd` | `victim` (built from `victim-image/`) | 219 | 219 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (attack.mitre.org/techniques/T1203/, fetched 2026-12-02 |
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols (fetched 2026-12-02) |
| Other | — | the dataset label) |
| Other | — | no CVE |
| Other | — | CAPEC none found |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source at commit 886afe27daac7ef5d1b269eb6dc93b639b6cd2cd (2017-12-07, master): server/ares.py ("Server: Ares" after_request header), server/api/__init__.py, agent/agent.py, agent/template_config.py; README "./ares.py runserver -h 0.0.0.0 -p 8080 --threaded" → the real Flask server (requirements.txt versions) and the real agent, unmodified except: config.py written from template_config.py as builder.py does (SERVER=http://victim:8080, HELLO_INTERVAL=1, IDLE_TIME=60, MAX_FAILED_CONNECTIONS=20, PERSIST=False); pyscreenshot.grab replaced by a stub returning a blank image (no display in the container); an operator script logs in to the web UI and queues commands (whoami, uname -a, screenshot, upload /etc/hostname).

## What it contains

- **Protocol:** HTTP/1.0-1.1 over TCP 8080 (Ares README default port, cleartext)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091030, 1091032, 1091033 (registered with --variant v2017)
- **Mission scope:** Ares Python RAT command-and-control over cleartext HTTP (TCP 8080), 2017 protocol (POST /api/<agent id>/hello|report|upload), for Snort 3 rules sids 1091030, 1091032, 1091033 (issue #91, T1203 "Botnet attack", tool Ares); variant lab of 1091030.ares_c2
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1203 2017 variant → attack.pcap, benign.pcap

### Exchange

30 of 438 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 49188 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /api/status HTTP/1.1
  p1-->>p0: [6] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [12] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [14] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [16] 0.001 s TCP HTTP/1.0 200 OK
  p1-->>p0: [18] 0.001 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [23] 0.003 s TCP 49194 → 8080 [SYN]
  p0->>p1: [26] 0.003 s HTTP GET / HTTP/1.1
  p1-->>p0: [28] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [30] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [34] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [36] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [38] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [40] 0.004 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [45] 0.005 s TCP 49210 → 8080 [SYN]
  p0->>p1: [48] 0.005 s HTTP GET /api/pop?queue=builds#amp;worker=build-01 HTTP/1.1
  p1-->>p0: [50] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [52] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [54] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [58] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [60] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [62] 0.006 s HTTP/JSON HTTP/1.0 200 OK , JSON (application/json)
  p0->>p1: [67] 0.007 s TCP 49214 → 8080 [SYN]
  p0->>p1: [70] 0.007 s HTTP/JSON POST /api/report HTTP/1.1 , JSON (application/…
  p1-->>p0: [72] 0.008 s TCP HTTP/1.0 200 OK
  Note over p0,p1: 408 more frame(s) not drawn, 259 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8"]
  y-axis "frames"
  bar [86, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44, 0, 44]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 398
  "HTTP/JSON" : 28
  "HTTP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:438 bytes:37615
  ip                                     frames:438 bytes:37615
    tcp                                  frames:438 bytes:37615
      http                               frames:40 bytes:8156
        json                             frames:28 bytes:4837
          tcp.segments                   frames:19 bytes:1899
        data-text-lines                  frames:1 bytes:101
          tcp.segments                   frames:1 bytes:101
        mime_multipart                   frames:1 bytes:768
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               219 18 kB         219 19 kB         438 37 kB         0.000000000         8.0637
```

Packets (first 40 of 438) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 49188 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761063155 TSecr=0 WS=128
    2   0.000030   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 49188 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077399794 TSecr=2761063155 WS=128
    3   0.000056   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761063155 TSecr=4077399794
    4   0.000145   172.22.0.2 → 172.22.0.1   HTTP 218 GET /api/status HTTP/1.1 
    5   0.000156   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 49188 [ACK] Seq=1 Ack=153 Win=65024 Len=0 TSval=4077399794 TSecr=2761063155
    6   0.000658   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.000693   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=18 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
    8   0.000733   172.22.0.1 → 172.22.0.2   TCP 102 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.000745   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=54 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   10   0.000790   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   11   0.000800   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=91 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   12   0.000823   172.22.0.1 → 172.22.0.2   TCP 98 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   13   0.000833   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=123 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   14   0.000851   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   15   0.000860   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=143 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   16   0.000877   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   17   0.000890   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=145 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   18   0.000909   172.22.0.1 → 172.22.0.2   HTTP/JSON 101 HTTP/1.0 200 OK , JSON (application/json)
   19   0.000918   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [ACK] Seq=153 Ack=180 Win=64256 Len=0 TSval=2761063156 TSecr=4077399795
   20   0.000964   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 49188 [FIN, ACK] Seq=180 Ack=153 Win=65024 Len=0 TSval=4077399795 TSecr=2761063156
   21   0.001631   172.22.0.2 → 172.22.0.1   TCP 66 49188 → 8080 [FIN, ACK] Seq=153 Ack=181 Win=64256 Len=0 TSval=2761063157 TSecr=4077399795
   22   0.001654   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 49188 [ACK] Seq=181 Ack=154 Win=65024 Len=0 TSval=4077399796 TSecr=2761063157
   23   0.003234   172.22.0.2 → 172.22.0.1   TCP 74 49194 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761063158 TSecr=0 WS=128
   24   0.003257   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 49194 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077399797 TSecr=2761063158 WS=128
   25   0.003272   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761063158 TSecr=4077399797
   26   0.003425   172.22.0.2 → 172.22.0.1   HTTP 280 GET / HTTP/1.1 
   27   0.003435   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 49194 [ACK] Seq=1 Ack=215 Win=65024 Len=0 TSval=4077399797 TSecr=2761063158
   28   0.003591   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   29   0.003604   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=18 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   30   0.003664   172.22.0.1 → 172.22.0.2   TCP 102 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   0.003672   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=54 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   32   0.003699   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   33   0.003706   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=91 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   34   0.003716   172.22.0.1 → 172.22.0.2   TCP 91 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   35   0.003721   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=116 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   36   0.003730   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   37   0.003735   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=136 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   38   0.003744   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   39   0.003750   172.22.0.2 → 172.22.0.1   TCP 66 49194 → 8080 [ACK] Seq=215 Ack=138 Win=64256 Len=0 TSval=2761063159 TSecr=4077399798
   40   0.003757   172.22.0.1 → 172.22.0.2   HTTP 101 HTTP/1.0 200 OK  (text/html)
… 398 more
```

</details>

## Mechanism: Ares RAT command and control, 2017 version (Flask server)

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

### In this trace

```mermaid
sequenceDiagram
  participant W as Build worker (generator)
  participant Q as Job-queue API (victim service)
  W->>Q: GET /api/pop, POST /api/report JSON, POST /api/upload
  W->>Q: POST /api/v1/agents/build-01/hello JSON
```

Real capture. Rules 1091030-1091033 stay silent.

### References

- [Ares at 886afe27da](https://github.com/sweetsoftware/Ares/tree/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd) — server/ares.py, server/api, agent/agent.py
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/api/pop?\"", "min": 5, "claim": "near miss: job-queue polling on /api/pop"},
  {"filter": "http.request.uri == \"/api/upload\"", "min": 1, "claim": "near miss: multipart upload to /api/upload"},
  {"filter": "http.server == \"Ares\" || http.request.uri contains \"botid=\" || mime_multipart.header.content-disposition contains \"uploaded\"", "max": 0, "claim": "no Ares marker"},
  {"filter": "http.request.uri matches \"/hello$\"", "min": 1, "claim": "near miss: a JSON hello to a REST API"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 438 frames (1..20000)
- PASS 'http.request' matches 20 frame(s), expected 15..∞
- PASS 'http' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/api/pop?"' matches 8 frame(s), expected 5..∞ [claim: near miss: job-queue polling on /api/pop]
- PASS 'http.request.uri == "/api/upload"' matches 1 frame(s), expected 1..∞ [claim: near miss: multipart upload to /api/upload]
- PASS 'http.server == "Ares" || http.request.uri contains "botid=" || mime_multipart.header.content-disposition contains "uploaded"' matches 0 frame(s), expected 0..0 [claim: no Ares marker]
- PASS 'http.request.uri matches "/hello$"' matches 1 frame(s), expected 1..∞ [claim: near miss: a JSON hello to a REST API]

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

- **Generator:** lab — a real implementation exists
- **Server/client:** victim built from python:2.7-slim + Flask 0.12.2 stack (Ares requirements.txt) + Ares 886afe27da server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 886afe27da agent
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
| `cyberlab-1091030-ares-c2-v2017-victim:latest` | `sha256:75f6d2e47112` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-v2017-generator:latest` | `sha256:94a3f4dbb295` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:2.7-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `5e6a254a84755e82…` | same |
| [`gen/benign_client.py`](../gen/benign_client.py) | `f2a92ef29a2e6978…` | same |
| [`gen/run.py`](../gen/run.py) | `6cde5da90075a461…` | same |
| [`gen/run_agent.py`](../gen/run_agent.py) | `d0e6086f706f29fd…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `04beaa227748eae0…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `ab22195b4a7d86c3…` | same |
| [`victim-image/benign_api.py`](../victim-image/benign_api.py) | `a1b5657cd6547352…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091030.ares_c2-v2017`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
