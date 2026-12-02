# attack-tcp.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:27:06Z; regenerate with: cyberlab doc <lab> attack-tcp.pcap -->

10 connections sending "U dun goofed" thousands of times in small segments; rule 1092041 (message) and rule 1092042 (>=300 payload segments under 100 bytes in 2 s by_src) fire.

| | |
|---|---|
| Mission | Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `t1498-loic` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:27:02Z |
| Frames | 4563 (ether, pcap) |
| Duration | 0.354722 seconds (first packet 2026-12-02 20:26:54.177735 UTC) |
| Size | 413440 bytes |
| SHA-256 | `56119184cc02c2f0fd201b136fdbfaa74574c075b674e1283b25eb606b59675b` |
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
  n0 -- "3040 frames" --> n1
  n1 -- "1523 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `5a:59:bf:97:74:d4` | `generator` (`python:3.12-slim`) | 3040 | 1523 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `02:27:f0:54:27:a9` | `victim` (`nginx:1.27-alpine`) | 1523 | 3040 | Docker, while the lab ran |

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

30 of 4563 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 59216 → 80 [SYN]
  p0->>p1: [2] 0.000 s TCP 59228 → 80 [SYN]
  p0->>p1: [7] 0.000 s TCP 59238 → 80 [SYN]
  p0->>p1: [10] 0.000 s TCP 59242 → 80 [SYN]
  p0->>p1: [13] 0.000 s TCP 59242 → 80 [PSH, ACK]
  p0->>p1: [15] 0.000 s TCP 59256 → 80 [SYN]
  p0->>p1: [16] 0.000 s TCP 59238 → 80 [PSH, ACK]
  p0->>p1: [20] 0.001 s TCP 59256 → 80 [PSH, ACK]
  p1-->>p0: [22] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [25] 0.001 s TCP 59228 → 80 [PSH, ACK]
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [30] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [33] 0.001 s TCP 59266 → 80 [SYN]
  p0->>p1: [36] 0.001 s TCP 59270 → 80 [SYN]
  p0->>p1: [37] 0.001 s TCP 59266 → 80 [PSH, ACK]
  p0->>p1: [41] 0.001 s TCP 59284 → 80 [SYN]
  p1-->>p0: [44] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [46] 0.001 s TCP 59284 → 80 [PSH, ACK]
  p0->>p1: [49] 0.001 s TCP 59296 → 80 [SYN]
  p1-->>p0: [52] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [55] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [56] 0.001 s TCP 59296 → 80 [PSH, ACK]
  p0->>p1: [60] 0.002 s TCP 59216 → 80 [PSH, ACK]
  p1-->>p0: [61] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [65] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [68] 0.002 s TCP 59238 → 80 [PSH, ACK]
  p0->>p1: [69] 0.002 s TCP 59270 → 80 [PSH, ACK]
  p1-->>p0: [71] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [74] 0.002 s TCP 59242 → 80 [PSH, ACK]
  p0->>p1: [75] 0.002 s TCP 59228 → 80 [PSH, ACK]
  Note over p0,p1: 4533 more frame(s) not drawn, 1533 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34"]
  y-axis "frames"
  bar [292, 273, 266, 270, 262, 242, 263, 265, 257, 263, 240, 259, 245, 224, 254, 261, 270, 157]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 4553
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4563 bytes:340408
  ip                                     frames:4563 bytes:340408
    tcp                                  frames:4563 bytes:340408
      http                               frames:10 bytes:3750
        data-text-lines                  frames:10 bytes:3750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1523 103 kB       3040 236 kB       4563 340 kB        0.000000000         0.3547
```

Packets (first 40 of 4563) (`tshark -n -r attack-tcp.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 59216 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259576 TSecr=0 WS=128
    2   0.000025   172.22.0.2 → 172.22.0.1   TCP 74 59228 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259576 TSecr=0 WS=128
    3   0.000030   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59216 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596215 TSecr=2760259576 WS=128
    4   0.000051   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59228 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596215 TSecr=2760259576 WS=128
    5   0.000053   172.22.0.2 → 172.22.0.1   TCP 66 59216 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259576 TSecr=4076596215
    6   0.000071   172.22.0.2 → 172.22.0.1   TCP 66 59228 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259576 TSecr=4076596215
    7   0.000140   172.22.0.2 → 172.22.0.1   TCP 74 59238 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259576 TSecr=0 WS=128
    8   0.000160   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59238 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596215 TSecr=2760259576 WS=128
    9   0.000176   172.22.0.2 → 172.22.0.1   TCP 66 59238 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259576 TSecr=4076596215
   10   0.000324   172.22.0.2 → 172.22.0.1   TCP 74 59242 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259576 TSecr=0 WS=128
   11   0.000338   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59242 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596215 TSecr=2760259576 WS=128
   12   0.000351   172.22.0.2 → 172.22.0.1   TCP 66 59242 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259576 TSecr=4076596215
   13   0.000421   172.22.0.2 → 172.22.0.1   TCP 78 59242 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760259576 TSecr=4076596215 [TCP segment of a reassembled PDU]
   14   0.000428   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59242 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076596215 TSecr=2760259576
   15   0.000456   172.22.0.2 → 172.22.0.1   TCP 74 59256 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259576 TSecr=0 WS=128
   16   0.000469   172.22.0.2 → 172.22.0.1   TCP 78 59238 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760259576 TSecr=4076596215 [TCP segment of a reassembled PDU]
   17   0.000472   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59256 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596215 TSecr=2760259576 WS=128
   18   0.000478   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59238 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076596215 TSecr=2760259576
   19   0.000484   172.22.0.2 → 172.22.0.1   TCP 66 59256 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259576 TSecr=4076596215
   20   0.000543   172.22.0.2 → 172.22.0.1   TCP 78 59256 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760259576 TSecr=4076596215 [TCP segment of a reassembled PDU]
   21   0.000548   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59256 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076596215 TSecr=2760259576
   22   0.000569   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   23   0.000578   172.22.0.2 → 172.22.0.1   TCP 66 59238 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760259576 TSecr=4076596215
   24   0.000612   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59238 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076596215 TSecr=2760259576
   25   0.000628   172.22.0.2 → 172.22.0.1   TCP 78 59228 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760259576 TSecr=4076596215 [TCP segment of a reassembled PDU]
   26   0.000650   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59228 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076596215 TSecr=2760259576
   27   0.000651   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   28   0.000690   172.22.0.2 → 172.22.0.1   TCP 66 59242 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760259576 TSecr=4076596215
   29   0.000713   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59242 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076596216 TSecr=2760259576
   30   0.000786   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   31   0.000810   172.22.0.2 → 172.22.0.1   TCP 66 59256 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760259577 TSecr=4076596216
   32   0.000825   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59256 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076596216 TSecr=2760259577
   33   0.001025   172.22.0.2 → 172.22.0.1   TCP 74 59266 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259577 TSecr=0 WS=128
   34   0.001045   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59266 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596216 TSecr=2760259577 WS=128
   35   0.001061   172.22.0.2 → 172.22.0.1   TCP 66 59266 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259577 TSecr=4076596216
   36   0.001165   172.22.0.2 → 172.22.0.1   TCP 74 59270 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760259577 TSecr=0 WS=128
   37   0.001177   172.22.0.2 → 172.22.0.1   TCP 78 59266 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760259577 TSecr=4076596216 [TCP segment of a reassembled PDU]
   38   0.001184   172.22.0.1 → 172.22.0.2   TCP 66 80 → 59266 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076596216 TSecr=2760259577
   39   0.001189   172.22.0.1 → 172.22.0.2   TCP 74 80 → 59270 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076596216 TSecr=2760259577 WS=128
   40   0.001205   172.22.0.2 → 172.22.0.1   TCP 66 59270 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760259577 TSecr=4076596216
… 4523 more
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

3000 sends of the default message on 10 reconnecting connections.

```mermaid
flowchart LR
  L[LOIC TCP x10] -->|U dun goofed x3000| V[victim]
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
  {"filter": "tcp.payload contains \"U dun goofed\"", "min": 1000, "claim": "the default LOIC message in many segments"},
  {"filter": "tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80", "min": 1000, "claim": "small segments, TCP_NODELAY"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 10, "claim": "10 threads, reconnecting"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4563 frames (1..10000)
- PASS 'tcp.payload contains "U dun goofed"' matches 3000 frame(s), expected 1000..∞ [claim: the default LOIC message in many segments]
- PASS 'tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80' matches 3000 frame(s), expected 1000..∞ [claim: small segments, TCP_NODELAY]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 10 frame(s), expected 10..∞ [claim: 10 threads, reconnecting]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-tcp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-tcp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-tcp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- **Server/client:** victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- **Command:** `cyberlab run <lab> attack-tcp`
- **Environment:** `MODE=attack-tcp`, `PCAP=attack-tcp`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack-tcp.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic.py victim attack-tcp` |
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

Generator output (last 1 lines of [`attack-tcp.generator.log`](attack-tcp.generator.log)):

```text
mode attack-tcp done, 3000 sends
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1498-loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-tcp` with the copy as `<lab-dir>`. It regenerates `out/attack-tcp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
