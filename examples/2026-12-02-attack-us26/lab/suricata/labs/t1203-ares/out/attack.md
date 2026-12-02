# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:32:41Z; regenerate with: cyberlab doc <lab> attack.pcap -->

The agent's hello polls, /report posts, a screenshot attempt (no display: a traceback is reported) and an /upload, with Server: Ares replies; rule 1092020 (agent request path) and rule 1092021 (Server: Ares) fire.

| | |
|---|---|
| Mission | Traces of the Ares botnet agent talking to its C2 server (hello polling, command output, screenshot attempt, upload) and of a benign python-requests REST client, for Suricata rules 1092020 and 1092021 |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `t1203-ares` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:32:36Z |
| Frames | 1964 (ether, pcap) |
| Duration | 44.670663 seconds (first packet 2026-12-02 20:31:30.695443 UTC) |
| Size | 205897 bytes |
| SHA-256 | `e1fdb6a244ce391a4d36d9f87b61d216eeee9dc7ddf9932813de68df7fb9539e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.24.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.24.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.24.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.24.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "993 frames" --> n1
  n1 -- "971 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `76:11:93:44:b3:70` | `generator` (built from `generator-image/`) | 993 | 971 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `0e:72:9c:af:7f:e4` | `victim` (built from `victim-image/`) | 971 | 993 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 1964 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 41268 → 8080 [SYN]
  p0->>p1: [4] 0.001 s HTTP/JSON POST /api/root_129817857274736/hello HTTP/1.1 ,…
  p1-->>p0: [6] 0.046 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.047 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.047 s TCP HTTP/1.0 200 OK
  p1-->>p0: [12] 0.047 s TCP HTTP/1.0 200 OK
  p1-->>p0: [14] 0.047 s TCP HTTP/1.0 200 OK
  p1-->>p0: [16] 0.047 s HTTP HTTP/1.0 200 OK
  p0->>p1: [21] 2.052 s TCP 41278 → 8080 [SYN]
  p0->>p1: [24] 2.052 s HTTP/JSON POST /api/root_129817857274736/hello HTTP/1.1 …
  p1-->>p0: [26] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [28] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [30] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [34] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [36] 2.074 s TCP HTTP/1.0 200 OK
  p1-->>p0: [38] 2.074 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [43] 2.078 s TCP 41280 → 8080 [SYN]
  p0->>p1: [46] 2.078 s HTTP POST /api/root_129817857274736/report HTTP/1.1  (ap…
  p1-->>p0: [48] 2.086 s TCP HTTP/1.0 200 OK
  p1-->>p0: [50] 2.087 s TCP HTTP/1.0 200 OK
  p1-->>p0: [52] 2.087 s TCP HTTP/1.0 200 OK
  p1-->>p0: [54] 2.087 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 2.087 s TCP HTTP/1.0 200 OK
  p1-->>p0: [58] 2.087 s HTTP HTTP/1.0 200 OK
  p0->>p1: [63] 2.101 s TCP 41290 → 8080 [SYN]
  p0->>p1: [66] 2.101 s HTTP/JSON POST /api/root_129817857274736/hello HTTP/1.1 …
  p0->>p1: [68] 2.106 s TCP 41292 → 8080 [SYN]
  p0->>p1: [71] 2.106 s HTTP POST /api/root_129817857274736/report HTTP/1.1  (ap…
  p1-->>p0: [73] 2.131 s TCP HTTP/1.0 200 OK
  Note over p0,p1: 1934 more frame(s) not drawn, 1177 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34", "36", "38", "40", "42", "44"]
  y-axis "frames"
  bar [20, 386, 80, 60, 80, 80, 80, 80, 80, 60, 80, 78, 80, 80, 80, 60, 80, 80, 80, 80, 65, 75, 40]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 1768
  "HTTP" : 108
  "HTTP/JSON" : 88
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1964 bytes:174449
  ip                                     frames:1964 bytes:174449
    tcp                                  frames:1964 bytes:174449
      http                               frames:196 bytes:43809
        json                             frames:88 bytes:33264
        tcp.segments                     frames:93 bytes:6398
        data-text-lines                  frames:5 bytes:378
          tcp.segments                   frames:5 bytes:378
        urlencoded-form                  frames:9 bytes:3269
        mime_multipart                   frames:1 bytes:500
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1               971 77 kB         993 96 kB        1964 174 kB        0.000000000        44.6707
```

Packets (first 40 of 1964) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 41268 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194929291 TSecr=0 WS=128
    2   0.000030   172.24.0.1 → 172.24.0.2   TCP 74 8080 → 41268 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135515748 TSecr=3194929291 WS=128
    3   0.000064   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194929292 TSecr=135515748
    4   0.000527   172.24.0.2 → 172.24.0.1   HTTP/JSON 378 POST /api/root_129817857274736/hello HTTP/1.1 , JSON (application/json)
    5   0.000544   172.24.0.1 → 172.24.0.2   TCP 66 8080 → 41268 [ACK] Seq=1 Ack=313 Win=64896 Len=0 TSval=135515748 TSecr=3194929292
    6   0.045902   172.24.0.1 → 172.24.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.045977   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=18 Win=64256 Len=0 TSval=3194929337 TSecr=135515793
    8   0.046937   172.24.0.1 → 172.24.0.2   TCP 106 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.046970   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=58 Win=64256 Len=0 TSval=3194929338 TSecr=135515794
   10   0.047001   172.24.0.1 → 172.24.0.2   TCP 85 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   11   0.047010   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=77 Win=64256 Len=0 TSval=3194929339 TSecr=135515795
   12   0.047025   172.24.0.1 → 172.24.0.2   TCP 80 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   13   0.047037   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=91 Win=64256 Len=0 TSval=3194929339 TSecr=135515795
   14   0.047077   172.24.0.1 → 172.24.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   15   0.047084   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=128 Win=64256 Len=0 TSval=3194929339 TSecr=135515795
   16   0.047097   172.24.0.1 → 172.24.0.2   HTTP 68 HTTP/1.0 200 OK 
   17   0.047103   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [ACK] Seq=313 Ack=130 Win=64256 Len=0 TSval=3194929339 TSecr=135515795
   18   0.047168   172.24.0.1 → 172.24.0.2   TCP 66 8080 → 41268 [FIN, ACK] Seq=130 Ack=313 Win=64896 Len=0 TSval=135515795 TSecr=3194929339
   19   0.047821   172.24.0.2 → 172.24.0.1   TCP 66 41268 → 8080 [FIN, ACK] Seq=313 Ack=131 Win=64256 Len=0 TSval=3194929339 TSecr=135515795
   20   0.047840   172.24.0.1 → 172.24.0.2   TCP 66 8080 → 41268 [ACK] Seq=131 Ack=314 Win=64896 Len=0 TSval=135515795 TSecr=3194929339
   21   2.052375   172.24.0.2 → 172.24.0.1   TCP 74 41278 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194931344 TSecr=0 WS=128
   22   2.052413   172.24.0.1 → 172.24.0.2   TCP 74 8080 → 41278 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135517800 TSecr=3194931344 WS=128
   23   2.052442   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194931344 TSecr=135517800
   24   2.052499   172.24.0.2 → 172.24.0.1   HTTP/JSON 378 POST /api/root_129817857274736/hello HTTP/1.1 , JSON (application/json)
   25   2.052507   172.24.0.1 → 172.24.0.2   TCP 66 8080 → 41278 [ACK] Seq=1 Ack=313 Win=64896 Len=0 TSval=135517800 TSecr=3194931344
   26   2.073937   172.24.0.1 → 172.24.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   27   2.074010   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=18 Win=64256 Len=0 TSval=3194931366 TSecr=135517821
   28   2.074062   172.24.0.1 → 172.24.0.2   TCP 106 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   29   2.074072   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=58 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   30   2.074090   172.24.0.1 → 172.24.0.2   TCP 85 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   2.074097   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=77 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   32   2.074110   172.24.0.1 → 172.24.0.2   TCP 80 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   33   2.074116   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=91 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   34   2.074147   172.24.0.1 → 172.24.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   35   2.074153   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=128 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   36   2.074166   172.24.0.1 → 172.24.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   37   2.074172   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=130 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   38   2.074184   172.24.0.1 → 172.24.0.2   HTTP 72 HTTP/1.0 200 OK  (text/html)
   39   2.074190   172.24.0.2 → 172.24.0.1   TCP 66 41278 → 8080 [ACK] Seq=313 Ack=136 Win=64256 Len=0 TSval=3194931366 TSecr=135517822
   40   2.074253   172.24.0.1 → 172.24.0.2   TCP 66 8080 → 41278 [FIN, ACK] Seq=136 Ack=313 Win=64896 Len=0 TSval=135517822 TSecr=3194931366
… 1924 more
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

45 s of the real agent with 5 queued commands.

```mermaid
flowchart LR
  A[agent] -->|hello polls, report, upload| S[Ares server]
  S -->|Server: Ares, commands| A
```

### References

- T1203 Exploitation for Client Execution: https://attack.mitre.org/techniques/T1203/
- T1071.001 Web Protocols: https://attack.mitre.org/techniques/T1071/001/
- Ares: https://github.com/sweetsoftware/Ares (agent/agent.py, server/ares.py, server/api/__init__.py)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && http.request.uri matches \"^/api/[^/]+_[0-9]+/hello$\"", "min": 10, "claim": "agent polls POST /api/<user>_<mac>/hello (agent.py server_hello)"},
  {"filter": "http.request.uri matches \"^/api/[^/]+_[0-9]+/report$\"", "min": 5, "claim": "command output sent to /report (send_output)"},
  {"filter": "http.request.uri matches \"^/api/[^/]+_[0-9]+/upload$\"", "min": 1, "claim": "file upload to /upload"},
  {"filter": "http.user_agent contains \"python-requests/2.18.4\"", "min": 10},
  {"filter": "http.server == \"Ares\"", "min": 10, "claim": "server replies carry Server: Ares (server/ares.py)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1964 frames (1..10000)
- PASS 'http.request.method == "POST" && http.request.uri matches "^/api/[^/]+_[0-9]+/hello$"' matches 88 frame(s), expected 10..∞ [claim: agent polls POST /api/<user>_<mac>/hello (agent.py server_hello)]
- PASS 'http.request.uri matches "^/api/[^/]+_[0-9]+/report$"' matches 9 frame(s), expected 5..∞ [claim: command output sent to /report (send_output)]
- PASS 'http.request.uri matches "^/api/[^/]+_[0-9]+/upload$"' matches 1 frame(s), expected 1..∞ [claim: file upload to /upload]
- PASS 'http.user_agent contains "python-requests/2.18.4"' matches 98 frame(s), expected 10..∞
- PASS 'http.server == "Ares"' matches 98 frame(s), expected 10..∞ [claim: server replies carry Server: Ares (server/ares.py)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real Ares agent and server (real request format, polling timing and server headers)
- **Server/client:** victim python:2.7.18-slim + Ares server (Flask 0.12.2, Werkzeug 0.12.2) or benign.py on the same stack; generator python:2.7.18-slim + Ares agent (requests 2.18.4) or benign_client.py
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /opt/gen.sh` |
| victim | built from `victim-image/Dockerfile` | `sh /srv/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1203-ares-victim:latest` | `sha256:7537c5a20cc2` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1203-ares-generator:latest` | `sha256:e9ce19dc4348` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
Traceback (most recent call last):
  File "/usr/local/lib/python2.7/threading.py", line 801, in __bootstrap_inner
    self.run()
  File "/usr/local/lib/python2.7/threading.py", line 754, in run
    self.__target(*self.__args, **self.__kwargs)
  File "agent.py", line 266, in screenshot
    screenshot = ImageGrab.grab()
  File "/usr/local/lib/python2.7/site-packages/pyscreenshot/__init__.py", line 46, in grab
    return _grab(to_file=False, childprocess=childprocess, backend=backend, bbox=bbox)
  File "/usr/local/lib/python2.7/site-packages/pyscreenshot/__init__.py", line 29, in _grab
    return run_in_childprocess(_grab_simple, imcodec.codec, to_file, backend, bbox, filename)
  File "/usr/local/lib/python2.7/site-packages/pyscreenshot/procutil.py", line 33, in run_in_childprocess
    raise e
FailedBackendError: Install at least one backend!
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1203-ares`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
