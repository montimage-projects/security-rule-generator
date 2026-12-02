# attack-tcp-random.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:27:27Z; regenerate with: cyberlab doc <lab> attack-tcp-random.pcap -->

The same with 6 random capitals appended; rules 1092041 and 1092042 fire.

| | |
|---|---|
| Mission | Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `t1498-loic` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:27:24Z |
| Frames | 4571 (ether, pcap) |
| Duration | 0.381724 seconds (first packet 2026-12-02 20:27:16.103059 UTC) |
| Size | 432096 bytes |
| SHA-256 | `ad0748c6e5facafe62140ea83c66d0129f5850646a6d7bac9ffe7db8b8bc03b2` |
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
  n1 -- "1531 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `5a:db:99:6e:8e:52` | `generator` (`python:3.12-slim`) | 3040 | 1531 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `12:60:29:64:e3:fa` | `victim` (`nginx:1.27-alpine`) | 1531 | 3040 | Docker, while the lab ran |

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

30 of 4571 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 37400 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 37402 → 80 [SYN]
  p0->>p1: [5] 0.000 s TCP 37418 → 80 [SYN]
  p0->>p1: [10] 0.000 s TCP 37418 → 80 [PSH, ACK]
  p0->>p1: [12] 0.000 s TCP 37400 → 80 [PSH, ACK]
  p0->>p1: [13] 0.000 s TCP 37402 → 80 [PSH, ACK]
  p1-->>p0: [16] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [19] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [22] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [25] 0.000 s TCP 37434 → 80 [SYN]
  p0->>p1: [28] 0.001 s TCP 37434 → 80 [PSH, ACK]
  p1-->>p0: [30] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [33] 0.001 s TCP 37450 → 80 [SYN]
  p0->>p1: [36] 0.001 s TCP 37464 → 80 [SYN]
  p0->>p1: [39] 0.001 s TCP 37464 → 80 [PSH, ACK]
  p1-->>p0: [41] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [42] 0.001 s TCP 37450 → 80 [PSH, ACK]
  p1-->>p0: [46] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [49] 0.002 s TCP 37470 → 80 [SYN]
  p0->>p1: [52] 0.002 s TCP 37478 → 80 [SYN]
  p0->>p1: [55] 0.002 s TCP 37434 → 80 [PSH, ACK]
  p0->>p1: [56] 0.002 s TCP 37418 → 80 [PSH, ACK]
  p0->>p1: [57] 0.002 s TCP 37492 → 80 [SYN]
  p0->>p1: [60] 0.002 s TCP 37478 → 80 [PSH, ACK]
  p0->>p1: [61] 0.002 s TCP 37470 → 80 [PSH, ACK]
  p0->>p1: [64] 0.002 s TCP 37492 → 80 [PSH, ACK]
  p1-->>p0: [66] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [67] 0.002 s TCP 37402 → 80 [PSH, ACK]
  p1-->>p0: [70] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [71] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  Note over p0,p1: 4541 more frame(s) not drawn, 1541 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38"]
  y-axis "frames"
  bar [305, 236, 269, 227, 268, 198, 254, 259, 253, 216, 190, 235, 239, 236, 242, 229, 238, 254, 214, 9]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 4561
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4571 bytes:358936
  ip                                     frames:4571 bytes:358936
    tcp                                  frames:4571 bytes:358936
      http                               frames:10 bytes:3750
        data-text-lines                  frames:10 bytes:3750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1531 104 kB       3040 254 kB       4571 358 kB        0.000000000         0.3817
```

Packets (first 40 of 4571) (`tshark -n -r attack-tcp-random.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 37400 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281501 TSecr=0 WS=128
    2   0.000029   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37400 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618140 TSecr=2760281501 WS=128
    3   0.000032   172.22.0.2 → 172.22.0.1   TCP 74 37402 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281501 TSecr=0 WS=128
    4   0.000038   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37402 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618140 TSecr=2760281501 WS=128
    5   0.000040   172.22.0.2 → 172.22.0.1   TCP 74 37418 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281501 TSecr=0 WS=128
    6   0.000047   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37418 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618140 TSecr=2760281501 WS=128
    7   0.000078   172.22.0.2 → 172.22.0.1   TCP 66 37402 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281501 TSecr=4076618140
    8   0.000100   172.22.0.2 → 172.22.0.1   TCP 66 37418 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281501 TSecr=4076618140
    9   0.000115   172.22.0.2 → 172.22.0.1   TCP 66 37400 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281501 TSecr=4076618140
   10   0.000222   172.22.0.2 → 172.22.0.1   TCP 84 37418 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=18 TSval=2760281501 TSecr=4076618140 [TCP segment of a reassembled PDU]
   11   0.000251   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37418 [ACK] Seq=1 Ack=19 Win=65152 Len=0 TSval=4076618140 TSecr=2760281501
   12   0.000260   172.22.0.2 → 172.22.0.1   TCP 84 37400 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=18 TSval=2760281501 TSecr=4076618140 [TCP segment of a reassembled PDU]
   13   0.000269   172.22.0.2 → 172.22.0.1   TCP 84 37402 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=18 TSval=2760281501 TSecr=4076618140 [TCP segment of a reassembled PDU]
   14   0.000270   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37400 [ACK] Seq=1 Ack=19 Win=65152 Len=0 TSval=4076618140 TSecr=2760281501
   15   0.000282   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37402 [ACK] Seq=1 Ack=19 Win=65152 Len=0 TSval=4076618140 TSecr=2760281501
   16   0.000328   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   17   0.000344   172.22.0.2 → 172.22.0.1   TCP 66 37418 → 80 [ACK] Seq=19 Ack=310 Win=64128 Len=0 TSval=2760281501 TSecr=4076618140
   18   0.000365   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37418 [FIN, ACK] Seq=310 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281501
   19   0.000407   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   20   0.000416   172.22.0.2 → 172.22.0.1   TCP 66 37400 → 80 [ACK] Seq=19 Ack=310 Win=64128 Len=0 TSval=2760281502 TSecr=4076618141
   21   0.000424   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37400 [FIN, ACK] Seq=310 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281502
   22   0.000459   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   23   0.000467   172.22.0.2 → 172.22.0.1   TCP 66 37402 → 80 [ACK] Seq=19 Ack=310 Win=64128 Len=0 TSval=2760281502 TSecr=4076618141
   24   0.000473   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37402 [FIN, ACK] Seq=310 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281502
   25   0.000484   172.22.0.2 → 172.22.0.1   TCP 74 37434 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281502 TSecr=0 WS=128
   26   0.000500   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37434 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618141 TSecr=2760281502 WS=128
   27   0.000513   172.22.0.2 → 172.22.0.1   TCP 66 37434 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281502 TSecr=4076618141
   28   0.000642   172.22.0.2 → 172.22.0.1   TCP 84 37434 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=18 TSval=2760281502 TSecr=4076618141 [TCP segment of a reassembled PDU]
   29   0.000654   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37434 [ACK] Seq=1 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281502
   30   0.000826   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   31   0.000849   172.22.0.2 → 172.22.0.1   TCP 66 37434 → 80 [ACK] Seq=19 Ack=310 Win=64128 Len=0 TSval=2760281502 TSecr=4076618141
   32   0.000865   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37434 [FIN, ACK] Seq=310 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281502
   33   0.000879   172.22.0.2 → 172.22.0.1   TCP 74 37450 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281502 TSecr=0 WS=128
   34   0.000896   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37450 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618141 TSecr=2760281502 WS=128
   35   0.000912   172.22.0.2 → 172.22.0.1   TCP 66 37450 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281502 TSecr=4076618141
   36   0.000922   172.22.0.2 → 172.22.0.1   TCP 74 37464 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760281502 TSecr=0 WS=128
   37   0.000936   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37464 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076618141 TSecr=2760281502 WS=128
   38   0.000949   172.22.0.2 → 172.22.0.1   TCP 66 37464 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760281502 TSecr=4076618141
   39   0.001123   172.22.0.2 → 172.22.0.1   TCP 84 37464 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=18 TSval=2760281502 TSecr=4076618141 [TCP segment of a reassembled PDU]
   40   0.001135   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37464 [ACK] Seq=1 Ack=19 Win=65152 Len=0 TSval=4076618141 TSecr=2760281502
… 4531 more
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

The same with 6 random capitals appended to each send.

```mermaid
flowchart LR
  L[LOIC TCP random] -->|U dun goofedABCDEF x3000| V[victim]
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
  {"filter": "tcp.payload matches \"U dun goofed[A-Z]{6}\"", "min": 1000, "claim": "message + 6 random capitals"},
  {"filter": "tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80", "min": 1000}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4571 frames (1..10000)
- PASS 'tcp.payload matches "U dun goofed[A-Z]{6}"' matches 3000 frame(s), expected 1000..∞ [claim: message + 6 random capitals]
- PASS 'tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80' matches 3000 frame(s), expected 1000..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-tcp-random"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-tcp-random.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-tcp-random.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- **Server/client:** victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- **Command:** `cyberlab run <lab> attack-tcp-random`
- **Environment:** `MODE=attack-tcp-random`, `PCAP=attack-tcp-random`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack-tcp-random.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic.py victim attack-tcp-random` |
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

Generator output (last 1 lines of [`attack-tcp-random.generator.log`](attack-tcp-random.generator.log)):

```text
mode attack-tcp-random done, 3000 sends
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1498-loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-tcp-random` with the copy as `<lab-dir>`. It regenerates `out/attack-tcp-random.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
