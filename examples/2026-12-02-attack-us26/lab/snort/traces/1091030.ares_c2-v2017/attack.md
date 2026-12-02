# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:48Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Agent POSTs /api/<user>_<MAC as decimal>/hello with JSON platform/hostname/username every second, replies carry "Server: Ares", command output POSTed to /api/<id>/report (form field output), 2 multipart uploads to /api/<id>/upload (field "uploaded"); rule 1091030 fires; rule 1091032 (hello beacon) fires; rule 1091033 fires.

| | |
|---|---|
| Mission | Produce Ares RAT (2017 version, Flask server) C2 traces and a benign job-queue API trace |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `1091030.ares_c2-v2017` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:40:05Z |
| Frames | 1106 (ether, pcap) |
| Duration | 19.275082 seconds (first packet 2026-12-02 20:39:38.415927 UTC) |
| Size | 119947 bytes |
| SHA-256 | `02b66e8f44c6c0c993f9abfdcbdc68a3320c47cdcfe17ff215d4a29963e2b43d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "557 frames" --> n1
  n1 -- "549 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `7e:18:f5:71:38:0c` | `generator` (built from `generator-image/`) | 557 | 549 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `02:87:04:59:95:02` | `victim` (built from `victim-image/`) | 549 | 557 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 1106 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 34458 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login HTTP/1.1
  p1-->>p0: [6] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [10] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [12] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [14] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [16] 0.077 s TCP HTTP/1.0 200 OK
  p1-->>p0: [18] 0.077 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [23] 0.101 s TCP 34460 → 8080 [SYN]
  p0->>p1: [26] 0.101 s HTTP POST /login HTTP/1.1  (application/x-www-form-urlen…
  p1-->>p0: [28] 0.116 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [30] 0.116 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [32] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [34] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [36] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [38] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [40] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [42] 0.117 s TCP HTTP/1.0 302 FOUND
  p1-->>p0: [44] 0.117 s HTTP HTTP/1.0 302 FOUND  (text/html)
  p0->>p1: [49] 0.133 s TCP 34474 → 8080 [SYN]
  p0->>p1: [52] 0.133 s HTTP GET /login HTTP/1.1
  p1-->>p0: [54] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [58] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [60] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [62] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [64] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [66] 0.149 s TCP HTTP/1.0 200 OK
  p1-->>p0: [68] 0.149 s HTTP HTTP/1.0 200 OK  (text/html)
  Note over p0,p1: 1076 more frame(s) not drawn, 661 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [118, 20, 20, 20, 102, 40, 40, 122, 40, 40, 122, 40, 40, 142, 40, 25, 35, 40, 40, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 998
  "HTTP" : 72
  "HTTP/JSON" : 36
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1106 bytes:102227
  ip                                     frames:1106 bytes:102227
    tcp                                  frames:1106 bytes:102227
      http                               frames:108 bytes:28019
        data-text-lines                  frames:8 bytes:3442
          tcp.segments                   frames:8 bytes:3442
        urlencoded-form                  frames:14 bytes:5560
        json                             frames:36 bytes:13608
        tcp.segments                     frames:46 bytes:3128
        mime_multipart                   frames:2 bytes:1658
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               549 47 kB         557 55 kB        1106 102 kB        0.000000000        19.2751
```

Packets (first 40 of 1106) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 34458 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761023814 TSecr=0 WS=128
    2   0.000029   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 34458 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077360453 TSecr=2761023814 WS=128
    3   0.000052   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761023814 TSecr=4077360453
    4   0.000114   172.22.0.2 → 172.22.0.1   HTTP 213 GET /login HTTP/1.1 
    5   0.000122   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 34458 [ACK] Seq=1 Ack=148 Win=65024 Len=0 TSval=4077360453 TSecr=2761023814
    6   0.076727   172.22.0.1 → 172.22.0.2   TCP 83 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.076809   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=18 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
    8   0.077191   172.22.0.1 → 172.22.0.2   TCP 106 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    9   0.077228   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=58 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
   10   0.077257   172.22.0.1 → 172.22.0.2   TCP 88 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   11   0.077268   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=80 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
   12   0.077284   172.22.0.1 → 172.22.0.2   TCP 80 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   13   0.077293   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=94 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
   14   0.077342   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   15   0.077351   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=131 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
   16   0.077366   172.22.0.1 → 172.22.0.2   TCP 68 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   17   0.077374   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=133 Win=64256 Len=0 TSval=2761023891 TSecr=4077360530
   18   0.077387   172.22.0.1 → 172.22.0.2   HTTP 1375 HTTP/1.0 200 OK  (text/html)
   19   0.077396   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [ACK] Seq=148 Ack=1442 Win=67072 Len=0 TSval=2761023891 TSecr=4077360530
   20   0.077480   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 34458 [FIN, ACK] Seq=1442 Ack=148 Win=65024 Len=0 TSval=4077360530 TSecr=2761023891
   21   0.078909   172.22.0.2 → 172.22.0.1   TCP 66 34458 → 8080 [FIN, ACK] Seq=148 Ack=1443 Win=67072 Len=0 TSval=2761023893 TSecr=4077360530
   22   0.078933   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 34458 [ACK] Seq=1443 Ack=149 Win=65024 Len=0 TSval=4077360532 TSecr=2761023893
   23   0.100979   172.22.0.2 → 172.22.0.1   TCP 74 34460 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761023915 TSecr=0 WS=128
   24   0.101026   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 34460 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077360554 TSecr=2761023915 WS=128
   25   0.101061   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761023915 TSecr=4077360554
   26   0.101140   172.22.0.2 → 172.22.0.1   HTTP 305 POST /login HTTP/1.1  (application/x-www-form-urlencoded)
   27   0.101151   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 34460 [ACK] Seq=1 Ack=240 Win=65024 Len=0 TSval=4077360554 TSecr=2761023915
   28   0.116396   172.22.0.1 → 172.22.0.2   TCP 86 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   29   0.116464   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=21 Win=64256 Len=0 TSval=2761023930 TSecr=4077360569
   30   0.116498   172.22.0.1 → 172.22.0.2   TCP 106 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   31   0.116508   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=61 Win=64256 Len=0 TSval=2761023931 TSecr=4077360570
   32   0.116521   172.22.0.1 → 172.22.0.2   TCP 87 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   33   0.116529   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=82 Win=64256 Len=0 TSval=2761023931 TSecr=4077360570
   34   0.116540   172.22.0.1 → 172.22.0.2   TCP 102 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   35   0.116547   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=118 Win=64256 Len=0 TSval=2761023931 TSecr=4077360570
   36   0.116557   172.22.0.1 → 172.22.0.2   TCP 80 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   37   0.116563   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=132 Win=64256 Len=0 TSval=2761023931 TSecr=4077360570
   38   0.116573   172.22.0.1 → 172.22.0.2   TCP 285 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
   39   0.116579   172.22.0.2 → 172.22.0.1   TCP 66 34460 → 8080 [ACK] Seq=240 Ack=351 Win=64128 Len=0 TSval=2761023931 TSecr=4077360570
   40   0.116604   172.22.0.1 → 172.22.0.2   TCP 103 HTTP/1.0 302 FOUND  [TCP segment of a reassembled PDU]
… 1066 more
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
  participant G as Agent + operator
  participant C as C2 server
  loop about 36 beacons
    G->>C: POST /api/<id>/hello
    C-->>G: Server: Ares
  end
  G->>C: reports and 2 uploads
```

Real capture. Rules 1091030, 1091032 and 1091033 fire.

### References

- [Ares at 886afe27da](https://github.com/sweetsoftware/Ares/tree/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd) — server/ares.py, server/api, agent/agent.py
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && http.request.uri matches \"^/api/[^/]+_[0-9]+/hello$\"", "min": 5, "claim": "agent beacons POST /api/<user>_<mac>/hello"},
  {"filter": "json.member_with_value contains \"platform\"", "min": 5, "claim": "hello body carries platform"},
  {"filter": "http.server == \"Ares\"", "min": 5, "claim": "replies carry Server: Ares"},
  {"filter": "http.request.method == \"POST\" && http.request.uri matches \"^/api/[^/]+/report$\"", "min": 3, "claim": "command output posted to /api/<id>/report"},
  {"filter": "http.request.method == \"POST\" && http.request.uri matches \"^/api/[^/]+/upload$\"", "min": 2, "claim": "two uploads (screenshot, file)"},
  {"filter": "mime_multipart.header.content-disposition contains \"uploaded\"", "min": 2, "claim": "multipart field \"uploaded\""}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1106 frames (1..20000)
- PASS 'http.request.method == "POST" && http.request.uri matches "^/api/[^/]+_[0-9]+/hello$"' matches 36 frame(s), expected 5..∞ [claim: agent beacons POST /api/<user>_<mac>/hello]
- PASS 'json.member_with_value contains "platform"' matches 36 frame(s), expected 5..∞ [claim: hello body carries platform]
- PASS 'http.server == "Ares"' matches 54 frame(s), expected 5..∞ [claim: replies carry Server: Ares]
- PASS 'http.request.method == "POST" && http.request.uri matches "^/api/[^/]+/report$"' matches 8 frame(s), expected 3..∞ [claim: command output posted to /api/<id>/report]
- PASS 'http.request.method == "POST" && http.request.uri matches "^/api/[^/]+/upload$"' matches 2 frame(s), expected 2..∞ [claim: two uploads (screenshot, file)]
- PASS 'mime_multipart.header.content-disposition contains "uploaded"' matches 2 frame(s), expected 2..∞ [claim: multipart field "uploaded"]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real implementation exists
- **Server/client:** victim built from python:2.7-slim + Flask 0.12.2 stack (Ares requirements.txt) + Ares 886afe27da server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 886afe27da agent
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-v2017-generator:latest` | `sha256:0ca97d2a80cb` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-v2017-victim:latest` | `sha256:a3af4c4b5aad` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 5 lines of [`attack.generator.log`](attack.generator.log)):

```text
('push', 'whoami', 200)
('push', 'uname -a', 200)
('push', 'screenshot', 200)
('push', 'upload /etc/hostname', 200)
attack done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091030.ares_c2-v2017`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
