# attack-http.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:26:26Z; regenerate with: cyberlab doc <lab> attack-http.pcap -->

About 600 GET / with only Host, User-Agent (random Firefox), Accept: */*, one connection each; rule 1092040 (>=50 such requests in 5 s by_src) fires.

| | |
|---|---|
| Mission | Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `t1498-loic` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:26:23Z |
| Frames | 4800 (ether, pcap) |
| Duration | 0.089741 seconds (first packet 2026-12-02 20:26:18.844551 UTC) |
| Size | 578039 bytes |
| SHA-256 | `55f447c5c7cd7c9e5d4908454e08e4f457103c4eecf14d555ad85dfd381e863b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "3000 frames" --> n1
  n1 -- "1800 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `12:d6:7e:5c:b1:4f` | `generator` (`python:3.12-slim`) | 3000 | 1800 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `36:29:37:c4:cb:82` | `victim` (`nginx:1.27-alpine`) | 1800 | 3000 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood and |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding (mapped to T1498.001 in the CAPEC STIX bundle, pages fetched 2026-12-02) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source, NewEraCracker/LOIC master: src/HTTPFlooder.cs, src/Functions.cs (RandomHttpHeader, RandomUserAgent, RandomString), src/XXPFlooder.cs, src/frmMain.cs (default message "U dun goofed"); first commit a4aa2b5 for the legacy request → loic.py sends the same bytes with the same socket pattern (new connection per HTTP request; persistent connection with repeated sends for TCP); departure: Python threads instead of the .NET BackgroundWorker, 10 threads, bounded counts

## What it contains

- **Protocol:** HTTP over TCP 80; raw TCP payload to port 80 for the TCP mode
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** LOIC direct network floods (HTTP and TCP modes) against an nginx web server, for Suricata flood rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack-http.pcap, attack-http-legacy.pcap, attack-tcp.pcap, attack-tcp-random.pcap, benign.pcap

### Exchange

30 of 4800 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 35480 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 35476 → 80 [SYN]
  p0->>p1: [5] 0.000 s TCP 35488 → 80 [SYN]
  p0->>p1: [7] 0.000 s TCP 35500 → 80 [SYN]
  p0->>p1: [8] 0.000 s TCP 35516 → 80 [SYN]
  p0->>p1: [10] 0.000 s TCP 35514 → 80 [SYN]
  p0->>p1: [11] 0.000 s TCP 35530 → 80 [SYN]
  p0->>p1: [22] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [24] 0.000 s TCP 35534 → 80 [SYN]
  p0->>p1: [26] 0.000 s TCP 35544 → 80 [SYN]
  p0->>p1: [27] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [32] 0.000 s TCP 35556 → 80 [SYN]
  p0->>p1: [35] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [37] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [38] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [39] 0.000 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [40] 0.000 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [45] 0.000 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [47] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [48] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [51] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [53] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [54] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [57] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [58] 0.000 s TCP 35480 → 80 [RST, ACK]
  p1-->>p0: [60] 0.000 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [62] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [64] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [65] 0.000 s TCP 35516 → 80 [RST, ACK]
  p0->>p1: [66] 0.000 s TCP 35488 → 80 [RST, ACK]
  Note over p0,p1: 4770 more frame(s) not drawn, 2400 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085"]
  y-axis "frames"
  bar [246, 256, 298, 240, 280, 280, 248, 302, 274, 276, 284, 264, 249, 297, 241, 258, 244, 263]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3600
  "HTTP" : 1200
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4800 bytes:501215
  ip                                     frames:4800 bytes:501215
    tcp                                  frames:4800 bytes:501215
      http                               frames:1200 bytes:254015
        data                             frames:600 bytes:138000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1800 222 kB       3000 279 kB       4800 501 kB        0.000000000         0.0897
```

Packets (first 40 of 4800) (`tshark -n -r attack-http.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 35480 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
    2   0.000012   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35480 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
    3   0.000013   172.22.0.2 → 172.22.0.1   TCP 74 35476 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
    4   0.000017   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35476 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
    5   0.000018   172.22.0.2 → 172.22.0.1   TCP 74 35488 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
    6   0.000020   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35488 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
    7   0.000034   172.22.0.2 → 172.22.0.1   TCP 74 35500 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
    8   0.000034   172.22.0.2 → 172.22.0.1   TCP 74 35516 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
    9   0.000038   172.22.0.2 → 172.22.0.1   TCP 66 35476 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   10   0.000039   172.22.0.2 → 172.22.0.1   TCP 74 35514 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
   11   0.000048   172.22.0.2 → 172.22.0.1   TCP 74 35530 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
   12   0.000049   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35516 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   13   0.000049   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35500 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   14   0.000051   172.22.0.2 → 172.22.0.1   TCP 66 35488 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   15   0.000051   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35514 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   16   0.000059   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35530 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   17   0.000062   172.22.0.2 → 172.22.0.1   TCP 66 35480 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   18   0.000065   172.22.0.2 → 172.22.0.1   TCP 66 35514 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   19   0.000066   172.22.0.2 → 172.22.0.1   TCP 66 35500 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   20   0.000066   172.22.0.2 → 172.22.0.1   TCP 66 35516 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   21   0.000074   172.22.0.2 → 172.22.0.1   TCP 66 35530 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   22   0.000076   172.22.0.2 → 172.22.0.1   HTTP 197 GET / HTTP/1.1 
   23   0.000082   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35476 [ACK] Seq=1 Ack=132 Win=65152 Len=0 TSval=4076560882 TSecr=2760224243
   24   0.000114   172.22.0.2 → 172.22.0.1   TCP 74 35534 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
   25   0.000123   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35534 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   26   0.000128   172.22.0.2 → 172.22.0.1   TCP 74 35544 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
   27   0.000131   172.22.0.2 → 172.22.0.1   HTTP 197 GET / HTTP/1.1 
   28   0.000135   172.22.0.2 → 172.22.0.1   TCP 66 35534 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   29   0.000137   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35488 [ACK] Seq=1 Ack=132 Win=65152 Len=0 TSval=4076560882 TSecr=2760224243
   30   0.000140   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35544 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   31   0.000155   172.22.0.2 → 172.22.0.1   TCP 66 35544 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   32   0.000160   172.22.0.2 → 172.22.0.1   TCP 74 35556 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760224243 TSecr=0 WS=128
   33   0.000168   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35556 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076560882 TSecr=2760224243 WS=128
   34   0.000178   172.22.0.2 → 172.22.0.1   TCP 66 35556 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760224243 TSecr=4076560882
   35   0.000181   172.22.0.2 → 172.22.0.1   HTTP 198 GET / HTTP/1.1 
   36   0.000185   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35480 [ACK] Seq=1 Ack=133 Win=65152 Len=0 TSval=4076560882 TSecr=2760224243
   37   0.000201   172.22.0.2 → 172.22.0.1   HTTP 191 GET / HTTP/1.1 
   38   0.000207   172.22.0.2 → 172.22.0.1   HTTP 190 GET / HTTP/1.1 
   39   0.000207   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   40   0.000208   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK
… 4760 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the LOIC attacker (one host, 10 threads)
- victim: nginx web server on port 80

LOIC floods a server from the attacker's host. In HTTP mode each thread opens a TCP connection, sends one short GET with a minimal header set, reads part of the reply, closes, and starts again. In TCP mode each thread opens a connection and sends a fixed message ("U dun goofed" by default) again and again with Nagle off, so every send is its own small segment, until the server closes the connection; then it reconnects.

```mermaid
sequenceDiagram
  participant G as generator (LOIC)
  participant V as victim (nginx)
  loop HTTP mode, per request
    G->>V: SYN / handshake
    G->>V: GET / (Host, User-Agent, Accept)
    V-->>G: 200 ok
  end
  loop TCP mode, per connection
    G->>V: "U dun goofed" (x hundreds, small segments)
    V-->>G: 400 / close
  end
```

### In this trace

600 requests, current LOIC header format.

```mermaid
flowchart LR
  L[LOIC x10 threads] -->|600 x new conn + GET| V[victim]
```

### References

- T1498.001 Direct Network Flood: https://attack.mitre.org/techniques/T1498/001/
- CAPEC-482 TCP Flood: https://capec.mitre.org/data/definitions/482.html
- CAPEC-125 Flooding: https://capec.mitre.org/data/definitions/125.html
- LOIC source: https://github.com/NewEraCracker/LOIC (src/HTTPFlooder.cs, src/XXPFlooder.cs, src/Functions.cs, src/frmMain.cs)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"GET\"", "min": 550, "claim": "about 600 flood requests"},
  {"filter": "http.request && !http.accept_language && !http.connection && http.accept == \"*/*\"", "min": 550, "claim": "LOIC header set: Host, User-Agent, Accept only"},
  {"filter": "http.user_agent contains \"Gecko/20100101 Firefox/\"", "min": 550, "claim": "random Firefox User-Agent (Functions.RandomUserAgent)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 550, "claim": "a new connection per request"},
  {"filter": "http.response", "min": 500}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4800 frames (1..10000)
- PASS 'http.request.method == "GET"' matches 600 frame(s), expected 550..∞ [claim: about 600 flood requests]
- PASS 'http.request && !http.accept_language && !http.connection && http.accept == "*/*"' matches 600 frame(s), expected 550..∞ [claim: LOIC header set: Host, User-Agent, Accept only]
- PASS 'http.user_agent contains "Gecko/20100101 Firefox/"' matches 600 frame(s), expected 550..∞ [claim: random Firefox User-Agent (Functions.RandomUserAgent)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 600 frame(s), expected 550..∞ [claim: a new connection per request]
- PASS 'http.response' matches 600 frame(s), expected 500..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-http"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-http.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack-http.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- **Server/client:** victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- **Command:** `cyberlab run <lab> attack-http`
- **Environment:** `MODE=attack-http`, `PCAP=attack-http`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack-http.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic.py victim attack-http` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `da7766d4740e4209…` | same |
| [`loic.py`](../loic.py) | `d319e421c2cc9f26…` | same |
| [`nginx.conf`](../nginx.conf) | `835a2dab86d83ee2…` | same |

Generator output (last 1 lines of [`attack-http.generator.log`](attack-http.generator.log)):

```text
mode attack-http done, 600 sends
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1498-loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-http` with the copy as `<lab-dir>`. It regenerates `out/attack-http.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
