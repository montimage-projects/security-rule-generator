# new-peer.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:21:41Z; regenerate with: cyberlab doc <lab> new-peer.pcap -->

An 8-second learning window with port-80 HTTP from the generator and client-a only, followed by client-b's first connections while the baseline continues.

| | |
|---|---|
| Mission | baseline learning window followed by a first contact from a new peer |
| Standards | none: behavior-shape evidence for baseline-learning rules, not a specific attack. |
| Lab | `new-peer` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:21:40Z |
| Frames | 550 (ether, pcap) |
| Duration | 17.432313 seconds (first packet 2026-12-04 11:21:17.195941 UTC) |
| Size | 59479 bytes |
| SHA-256 | `1406c8481d24f99981a906630e92eadfd89e1ece2508e9ab882fb622596f64c8` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `192.0.2.140`** (lab service `victim`, `nginx:1.27-alpine`); **Generator `192.0.2.141`** (lab service `generator`, `python:3.12-slim`); **Client-a `192.0.2.142`** (lab service `client-a`, `python:3.12-slim`); **New peer `192.0.2.143`** (lab service `client-b`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>192.0.2.140<br/>service victim<br/>nginx:1.27-alpine"]
    n1["Generator<br/>192.0.2.141<br/>service generator<br/>python:3.12-slim"]
    n2["Client-a<br/>192.0.2.142<br/>service client-a<br/>python:3.12-slim"]
    n3["New peer<br/>192.0.2.143<br/>service client-b<br/>python:3.12-slim"]
  end
  n1 -- "140 frames" --> n0
  n0 -- "140 frames" --> n1
  n2 -- "100 frames" --> n0
  n0 -- "100 frames" --> n2
  n3 -- "35 frames" --> n0
  n0 -- "35 frames" --> n3
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `192.0.2.140` | `02:43:93:8c:8d:b6` | `victim` (`nginx:1.27-alpine`) | 275 | 275 | `Roles:` line in mechanism.md |
| Generator | `192.0.2.141` | `5e:8b:2b:34:a2:70` | `generator` (`python:3.12-slim`) | 140 | 140 | `Roles:` line in mechanism.md |
| Client-a | `192.0.2.142` | `12:34:48:60:4e:6e` | `client-a` (`python:3.12-slim`) | 100 | 100 | `Roles:` line in mechanism.md |
| New peer | `192.0.2.143` | `4e:4e:9d:9e:c8:19` | `client-b` (`python:3.12-slim`) | 35 | 35 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: behavior-shape evidence for baseline-learning rules, not a specific attack.

**Method followed:** a copy of the `multi-client-baseline` template with two modes: real nginx and real Python clients generate the traffic; in `new-peer` client-b stays silent for the startup plus the 8-second learning window and then connects, in `new-peer-benign` it keeps the baseline from the start.

## What it contains

- **Protocol:** cleartext HTTP/1.1 over TCP port 80.
- **Made for:** `montimage-projects/security-rule-generator` rule 297 (`examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml`), a baseline-learning rule that flags a TCP SYN between two hosts that never connected during the learning window.
- **Mission scope:** one victim web server, one generator and two clients on an internal TEST-NET Docker network; the generator and client-a learn a cleartext HTTP baseline, and client-b first connects only after the learning window.

### Exchange

30 of 550 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client-a<br/>192.0.2.142
  participant p1 as Victim<br/>192.0.2.140
  participant p2 as Generator<br/>192.0.2.141
  p0->>p1: [1] 0.000 s TCP 55886 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.881 s TCP 55900 → 80 [SYN]
  p0->>p1: [14] 0.881 s HTTP GET / HTTP/1.1
  p1->>p0: [16] 0.882 s HTTP HTTP/1.1 200 OK
  p2->>p1: [21] 1.252 s TCP 44872 → 80 [SYN]
  p2->>p1: [24] 1.252 s HTTP GET / HTTP/1.1
  p1->>p2: [26] 1.252 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 1.780 s TCP 55912 → 80 [SYN]
  p0->>p1: [34] 1.780 s HTTP GET / HTTP/1.1
  p1->>p0: [36] 1.780 s HTTP HTTP/1.1 200 OK
  p2->>p1: [41] 1.831 s TCP 44884 → 80 [SYN]
  p2->>p1: [44] 1.831 s HTTP GET / HTTP/1.1
  p1->>p2: [46] 1.831 s HTTP HTTP/1.1 200 OK
  p2->>p1: [51] 2.431 s TCP 44888 → 80 [SYN]
  p2->>p1: [54] 2.431 s HTTP GET / HTTP/1.1
  p1->>p2: [56] 2.431 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 2.680 s TCP 55924 → 80 [SYN]
  p0->>p1: [64] 2.680 s HTTP GET / HTTP/1.1
  p1->>p0: [66] 2.680 s HTTP HTTP/1.1 200 OK
  p2->>p1: [71] 3.031 s TCP 44896 → 80 [SYN]
  p2->>p1: [74] 3.031 s HTTP GET / HTTP/1.1
  p1->>p2: [76] 3.031 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 3.580 s TCP 55932 → 80 [SYN]
  p0->>p1: [84] 3.580 s HTTP GET / HTTP/1.1
  p1->>p0: [86] 3.580 s HTTP HTTP/1.1 200 OK
  p2->>p1: [91] 3.631 s TCP 44906 → 80 [SYN]
  p2->>p1: [94] 3.631 s HTTP GET / HTTP/1.1
  p1->>p2: [96] 3.631 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 520 more frame(s) not drawn, 385 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17"]
  y-axis "frames"
  bar [20, 30, 20, 30, 30, 20, 30, 30, 30, 30, 40, 30, 40, 40, 30, 40, 40, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 440
  "HTTP" : 110
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:550 bytes:50655
  ip                                     frames:550 bytes:50655
    tcp                                  frames:550 bytes:50655
      http                               frames:110 bytes:20735
        data                             frames:55 bytes:12375
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.141          <-> 192.0.2.140              140 13 kB         140 11 kB         280 25 kB         1.251985000        16.1803
192.0.2.142          <-> 192.0.2.140              100 9940 bytes     100 8480 bytes     200 18 kB         0.000000000        17.0806
192.0.2.143          <-> 192.0.2.140               35 3479 bytes      35 2968 bytes      70 6447 bytes    10.124189000         6.5770
```

Packets (first 40 of 550) (`tshark -n -r new-peer.pcap`):

```text
    1   0.000000  192.0.2.142 → 192.0.2.140  TCP 74 55886 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946350713 TSecr=0 WS=128
    2   0.000021  192.0.2.140 → 192.0.2.142  TCP 74 80 → 55886 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715283822 TSecr=946350713 WS=128
    3   0.000040  192.0.2.142 → 192.0.2.140  TCP 66 55886 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946350713 TSecr=3715283822
    4   0.000082  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
    5   0.000089  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55886 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715283822 TSecr=946350713
    6   0.000183  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
    7   0.000202  192.0.2.142 → 192.0.2.140  TCP 66 55886 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946350713 TSecr=3715283822
    8   0.000233  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55886 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715283822 TSecr=946350713
    9   0.000259  192.0.2.142 → 192.0.2.140  TCP 66 55886 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946350713 TSecr=3715283822
   10   0.000266  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55886 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715283822 TSecr=946350713
   11   0.880995  192.0.2.142 → 192.0.2.140  TCP 74 55900 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946351594 TSecr=0 WS=128
   12   0.881046  192.0.2.140 → 192.0.2.142  TCP 74 80 → 55900 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715284703 TSecr=946351594 WS=128
   13   0.881081  192.0.2.142 → 192.0.2.140  TCP 66 55900 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946351594 TSecr=3715284703
   14   0.881154  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   15   0.881167  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55900 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715284703 TSecr=946351594
   16   0.881527  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
   17   0.881593  192.0.2.142 → 192.0.2.140  TCP 66 55900 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946351595 TSecr=3715284704
   18   0.881677  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55900 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715284704 TSecr=946351595
   19   0.881771  192.0.2.142 → 192.0.2.140  TCP 66 55900 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946351595 TSecr=3715284704
   20   0.881796  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55900 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715284704 TSecr=946351595
   21   1.251985  192.0.2.141 → 192.0.2.140  TCP 74 44872 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=503343248 TSecr=0 WS=128
   22   1.252003  192.0.2.140 → 192.0.2.141  TCP 74 80 → 44872 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3563477396 TSecr=503343248 WS=128
   23   1.252015  192.0.2.141 → 192.0.2.140  TCP 66 44872 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=503343248 TSecr=3563477396
   24   1.252045  192.0.2.141 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   25   1.252048  192.0.2.140 → 192.0.2.141  TCP 66 80 → 44872 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3563477396 TSecr=503343248
   26   1.252177  192.0.2.140 → 192.0.2.141  HTTP 225 HTTP/1.1 200 OK 
   27   1.252192  192.0.2.141 → 192.0.2.140  TCP 66 44872 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=503343248 TSecr=3563477396
   28   1.252221  192.0.2.140 → 192.0.2.141  TCP 66 80 → 44872 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3563477396 TSecr=503343248
   29   1.252234  192.0.2.141 → 192.0.2.140  TCP 66 44872 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=503343248 TSecr=3563477396
   30   1.252239  192.0.2.140 → 192.0.2.141  TCP 66 80 → 44872 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3563477396 TSecr=503343248
   31   1.779974  192.0.2.142 → 192.0.2.140  TCP 74 55912 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946352493 TSecr=0 WS=128
   32   1.779994  192.0.2.140 → 192.0.2.142  TCP 74 80 → 55912 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715285602 TSecr=946352493 WS=128
   33   1.780012  192.0.2.142 → 192.0.2.140  TCP 66 55912 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946352493 TSecr=3715285602
   34   1.780051  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   35   1.780057  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55912 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715285602 TSecr=946352493
   36   1.780154  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
   37   1.780170  192.0.2.142 → 192.0.2.140  TCP 66 55912 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946352493 TSecr=3715285602
   38   1.780201  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55912 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715285602 TSecr=946352493
   39   1.780226  192.0.2.142 → 192.0.2.140  TCP 66 55912 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946352493 TSecr=3715285602
   40   1.780233  192.0.2.140 → 192.0.2.142  TCP 66 80 → 55912 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715285602 TSecr=946352493
… 510 more
```

</details>

## Mechanism: multi-client baseline, then a first contact from a new peer

**Who is who:** the `victim` is nginx at `192.0.2.140` on TCP port 80; the `generator` at `192.0.2.141` and `client-a` at `192.0.2.142` keep the baseline; `client-b` at `192.0.2.143` is the new peer. The capture shares the victim's network namespace, so every client-victim request and response is visible.

This lab is a copy of the `multi-client-baseline` template (cyberlab #32) whose `baseline_client.py` gains two modes and drops the template's four: only the start time of client-b changes. Nothing else differs: same images, addresses, pacing (generator every 0.6 s, client-a every 0.9 s, client-b every 1.1 s) and capture filter.

### In this trace

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b new peer
  participant G as Generator benign host
  participant V as Victim nginx
  Note over A,V: first 8 s, generator and client-a only
  A->>V: HTTP GET port 80
  G->>V: HTTP GET port 80
  Note over B: silent for startup + learning window + 1 s
  loop after the learning window
    B->>V: first HTTP GET port 80 (new host pair)
    A->>V: HTTP GET port 80
    G->>V: HTTP GET port 80
  end
```

### References

No public reference found.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && http.request && tcp.dstport == 80", "min": 8, "claim": "the first 8 seconds learn a port-80 baseline"},
  {"filter": "frame.time_relative < 8 && http.request && ip.src == 192.0.2.141", "min": 4, "claim": "the generator is in the learning window"},
  {"filter": "frame.time_relative < 8 && http.request && ip.src == 192.0.2.142", "min": 4, "claim": "client-a is in the learning window"},
  {"filter": "frame.time_relative < 8 && ip.addr == 192.0.2.143", "max": 0, "claim": "the new peer sends and receives nothing in the first 8 seconds"},
  {"filter": "frame.time_relative >= 8 && http.request && ip.src == 192.0.2.143", "min": 3, "claim": "after the learning window the new peer connects to the victim"},
  {"filter": "frame.time_relative >= 8 && http.request && ip.src == 192.0.2.141", "min": 4, "claim": "the baseline continues after the window"},
  {"filter": "http.response.code == 200 && ip.dst == 192.0.2.143", "min": 3, "claim": "the victim answers the new peer with real HTTP 200 responses"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 550 frames (1..10000)
- PASS 'frame.time_relative < 8 && http.request && tcp.dstport == 80' matches 21 frame(s), expected 8..∞ [claim: the first 8 seconds learn a port-80 baseline]
- PASS 'frame.time_relative < 8 && http.request && ip.src == 192.0.2.141' matches 12 frame(s), expected 4..∞ [claim: the generator is in the learning window]
- PASS 'frame.time_relative < 8 && http.request && ip.src == 192.0.2.142' matches 9 frame(s), expected 4..∞ [claim: client-a is in the learning window]
- PASS 'frame.time_relative < 8 && ip.addr == 192.0.2.143' matches 0 frame(s), expected 0..0 [claim: the new peer sends and receives nothing in the first 8 seconds]
- PASS 'frame.time_relative >= 8 && http.request && ip.src == 192.0.2.143' matches 7 frame(s), expected 3..∞ [claim: after the learning window the new peer connects to the victim]
- PASS 'frame.time_relative >= 8 && http.request && ip.src == 192.0.2.141' matches 16 frame(s), expected 4..∞ [claim: the baseline continues after the window]
- PASS 'http.response.code == 200 && ip.dst == 192.0.2.143' matches 7 frame(s), expected 3..∞ [claim: the victim answers the new peer with real HTTP 200 responses]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode new-peer"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/new-peer.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/new-peer.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> new-peer`
- **Environment:** `MODE=new-peer`, `PCAP=new-peer`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/new-peer.pcap tcp port 80 or tcp port 8080 or icmp` (network of `service:victim`) |
| client-a | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer client-a` |
| client-b | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer client-b` |
| generator | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer generator` |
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
| [`baseline_client.py`](../baseline_client.py) | `bb1ee94c0e60ef7c…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a5831e1e957a312a…` | same |
| [`nginx.conf`](../nginx.conf) | `a96021fb56494bfb…` | same |

Generator output (last 2 lines of [`new-peer.generator.log`](new-peer.generator.log)):

```text
generator: baseline sent 14 request(s), 0 failed
generator: mode new-peer sent 28 request burst(s), 0 failed
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`new-peer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> new-peer` with the copy as `<lab-dir>`. It regenerates `out/new-peer.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
