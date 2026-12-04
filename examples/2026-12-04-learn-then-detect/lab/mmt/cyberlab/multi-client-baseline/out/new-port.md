# new-port.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:16:52Z; regenerate with: cyberlab doc <lab> new-port.pcap -->

An 8-second learning window with port-80 HTTP traffic from the generator and both benign clients and no port-8080 traffic, followed by generator requests to the victim's new port 8080 while the baseline continues.

| | |
|---|---|
| Mission | baseline learning windows followed by per-host peer-port and rate deviations |
| Standards | none: behavior-shape evidence for baseline-learning rules, not a specific attack. |
| Lab | `multi-client-baseline` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:16:51Z |
| Frames | 790 (ether, pcap) |
| Duration | 18.048717 seconds (first packet 2026-12-04 11:16:27.562119 UTC) |
| Size | 85549 bytes |
| SHA-256 | `c0fee55004cfcaaee647896269a80ae67c5a0f58f9b9fa419dfa83ebf01c0556` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `192.0.2.140`** (lab service `victim`, `nginx:1.27-alpine`); **Generator `192.0.2.141`** (lab service `generator`, `python:3.12-slim`); **Client-a `192.0.2.142`** (lab service `client-a`, `python:3.12-slim`); **Client-b `192.0.2.143`** (lab service `client-b`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>192.0.2.140<br/>service victim<br/>nginx:1.27-alpine"]
    n1["Generator<br/>192.0.2.141<br/>service generator<br/>python:3.12-slim"]
    n2["Client-a<br/>192.0.2.142<br/>service client-a<br/>python:3.12-slim"]
    n3["Client-b<br/>192.0.2.143<br/>service client-b<br/>python:3.12-slim"]
  end
  n1 -- "210 frames" --> n0
  n0 -- "210 frames" --> n1
  n2 -- "100 frames" --> n0
  n0 -- "100 frames" --> n2
  n3 -- "85 frames" --> n0
  n0 -- "85 frames" --> n3
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `192.0.2.140` | `a6:1e:e5:38:eb:aa` | `victim` (`nginx:1.27-alpine`) | 395 | 395 | `Roles:` line in mechanism.md |
| Generator | `192.0.2.141` | `52:6a:1a:2b:df:dd` | `generator` (`python:3.12-slim`) | 210 | 210 | `Roles:` line in mechanism.md |
| Client-a | `192.0.2.142` | `52:2d:10:cf:70:d6` | `client-a` (`python:3.12-slim`) | 100 | 100 | `Roles:` line in mechanism.md |
| Client-b | `192.0.2.143` | `02:10:1f:ac:31:12` | `client-b` (`python:3.12-slim`) | 85 | 85 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: behavior-shape evidence for baseline-learning rules, not a specific attack.

**Method followed:** real containers generate the traffic. nginx serves both ports; two Python clients remain benign throughout; the generator keeps an 8-second port-80 learning window before adding port 8080 or increasing its request rate, with benign twin modes that never deviate.

## What it contains

- **Protocol:** cleartext HTTP/1.1 over TCP ports 80 and 8080.
- **Made for:** `montimage-projects/security-rule-generator` baseline-learning rules that learn per-host behavior and then detect a new peer or port, or a rate above the learned baseline.
- **Mission scope:** one victim web server, one deviating generator and two benign clients on an internal TEST-NET Docker network; all three clients first learn a cleartext HTTP baseline, then only the generator deviates.

### Exchange

30 of 790 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client-a<br/>192.0.2.142
  participant p1 as Victim<br/>192.0.2.140
  participant p2 as Client-b<br/>192.0.2.143
  participant p3 as Generator<br/>192.0.2.141
  p0->>p1: [1] 0.000 s TCP 51074 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p2->>p1: [11] 0.471 s TCP 55836 → 80 [SYN]
  p2->>p1: [14] 0.471 s HTTP GET / HTTP/1.1
  p1->>p2: [16] 0.471 s HTTP HTTP/1.1 200 OK
  p3->>p1: [21] 0.856 s TCP 51840 → 80 [SYN]
  p3->>p1: [24] 0.856 s HTTP GET / HTTP/1.1
  p1->>p3: [26] 0.857 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.871 s TCP 51088 → 80 [SYN]
  p0->>p1: [34] 0.871 s HTTP GET / HTTP/1.1
  p1->>p0: [36] 0.871 s HTTP HTTP/1.1 200 OK
  p3->>p1: [41] 1.437 s TCP 51846 → 80 [SYN]
  p3->>p1: [44] 1.437 s HTTP GET / HTTP/1.1
  p1->>p3: [46] 1.437 s HTTP HTTP/1.1 200 OK
  p2->>p1: [51] 1.549 s TCP 55838 → 80 [SYN]
  p2->>p1: [54] 1.549 s HTTP GET / HTTP/1.1
  p1->>p2: [56] 1.549 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.771 s TCP 51094 → 80 [SYN]
  p0->>p1: [64] 1.771 s HTTP GET / HTTP/1.1
  p1->>p0: [66] 1.772 s HTTP HTTP/1.1 200 OK
  p3->>p1: [71] 2.037 s TCP 51852 → 80 [SYN]
  p3->>p1: [74] 2.037 s HTTP GET / HTTP/1.1
  p1->>p3: [76] 2.037 s HTTP HTTP/1.1 200 OK
  p3->>p1: [81] 2.637 s TCP 51854 → 80 [SYN]
  p3->>p1: [84] 2.637 s HTTP GET / HTTP/1.1
  p1->>p3: [86] 2.637 s HTTP HTTP/1.1 200 OK
  p2->>p1: [91] 2.649 s TCP 55846 → 80 [SYN]
  p2->>p1: [94] 2.649 s HTTP GET / HTTP/1.1
  p1->>p2: [96] 2.649 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 760 more frame(s) not drawn, 553 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [40, 30, 40, 40, 30, 40, 30, 30, 50, 60, 40, 60, 60, 40, 60, 60, 40, 30, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 632
  "HTTP" : 158
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:790 bytes:72885
  ip                                     frames:790 bytes:72885
    tcp                                  frames:790 bytes:72885
      http                               frames:158 bytes:29909
        data                             frames:79 bytes:17775
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.141          <-> 192.0.2.140              210 20 kB         210 17 kB         420 38 kB         0.856200000        16.1814
192.0.2.142          <-> 192.0.2.140              100 9940 bytes     100 8480 bytes     200 18 kB         0.000000000        17.0716
192.0.2.143          <-> 192.0.2.140               85 8449 bytes      85 7208 bytes     170 15 kB         0.470955000        17.5778
```

Packets (first 40 of 790) (`tshark -n -r new-port.pcap`):

```text
    1   0.000000  192.0.2.142 → 192.0.2.140  TCP 74 51074 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946061079 TSecr=0 WS=128
    2   0.000019  192.0.2.140 → 192.0.2.142  TCP 74 80 → 51074 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3714994188 TSecr=946061079 WS=128
    3   0.000038  192.0.2.142 → 192.0.2.140  TCP 66 51074 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946061079 TSecr=3714994188
    4   0.000083  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
    5   0.000089  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51074 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3714994188 TSecr=946061079
    6   0.000199  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
    7   0.000222  192.0.2.142 → 192.0.2.140  TCP 66 51074 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946061079 TSecr=3714994188
    8   0.000255  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51074 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3714994188 TSecr=946061079
    9   0.000295  192.0.2.142 → 192.0.2.140  TCP 66 51074 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946061079 TSecr=3714994188
   10   0.000312  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51074 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3714994189 TSecr=946061079
   11   0.470955  192.0.2.143 → 192.0.2.140  TCP 74 55836 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=139873313 TSecr=0 WS=128
   12   0.470972  192.0.2.140 → 192.0.2.143  TCP 74 80 → 55836 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=553680568 TSecr=139873313 WS=128
   13   0.470983  192.0.2.143 → 192.0.2.140  TCP 66 55836 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=139873313 TSecr=553680568
   14   0.471010  192.0.2.143 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   15   0.471013  192.0.2.140 → 192.0.2.143  TCP 66 80 → 55836 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=553680568 TSecr=139873313
   16   0.471129  192.0.2.140 → 192.0.2.143  HTTP 225 HTTP/1.1 200 OK 
   17   0.471143  192.0.2.143 → 192.0.2.140  TCP 66 55836 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=139873313 TSecr=553680568
   18   0.471165  192.0.2.140 → 192.0.2.143  TCP 66 80 → 55836 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=553680568 TSecr=139873313
   19   0.471176  192.0.2.143 → 192.0.2.140  TCP 66 55836 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=139873313 TSecr=553680568
   20   0.471179  192.0.2.140 → 192.0.2.143  TCP 66 80 → 55836 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=553680568 TSecr=139873313
   21   0.856200  192.0.2.141 → 192.0.2.140  TCP 74 51840 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=503053218 TSecr=0 WS=128
   22   0.856215  192.0.2.140 → 192.0.2.141  TCP 74 80 → 51840 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3563187366 TSecr=503053218 WS=128
   23   0.856226  192.0.2.141 → 192.0.2.140  TCP 66 51840 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=503053218 TSecr=3563187366
   24   0.856256  192.0.2.141 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   25   0.856259  192.0.2.140 → 192.0.2.141  TCP 66 80 → 51840 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3563187366 TSecr=503053218
   26   0.856538  192.0.2.140 → 192.0.2.141  HTTP 225 HTTP/1.1 200 OK 
   27   0.856560  192.0.2.141 → 192.0.2.140  TCP 66 51840 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=503053219 TSecr=3563187367
   28   0.856597  192.0.2.140 → 192.0.2.141  TCP 66 80 → 51840 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3563187367 TSecr=503053219
   29   0.856636  192.0.2.141 → 192.0.2.140  TCP 66 51840 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=503053219 TSecr=3563187367
   30   0.856647  192.0.2.140 → 192.0.2.141  TCP 66 80 → 51840 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3563187367 TSecr=503053219
   31   0.870705  192.0.2.142 → 192.0.2.140  TCP 74 51088 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946061950 TSecr=0 WS=128
   32   0.870722  192.0.2.140 → 192.0.2.142  TCP 74 80 → 51088 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3714995059 TSecr=946061950 WS=128
   33   0.870735  192.0.2.142 → 192.0.2.140  TCP 66 51088 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946061950 TSecr=3714995059
   34   0.870756  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   35   0.870759  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51088 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3714995059 TSecr=946061950
   36   0.870920  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
   37   0.870933  192.0.2.142 → 192.0.2.140  TCP 66 51088 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946061950 TSecr=3714995059
   38   0.870959  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51088 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3714995059 TSecr=946061950
   39   0.870973  192.0.2.142 → 192.0.2.140  TCP 66 51088 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946061950 TSecr=3714995059
   40   0.870976  192.0.2.140 → 192.0.2.142  TCP 66 80 → 51088 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3714995059 TSecr=946061950
… 750 more
```

</details>

## Mechanism: multi-client baseline, then one per-host deviation

**Who is who:** the `victim` is nginx at `192.0.2.140`, listening on TCP ports 80 and 8080; the `generator` is the host whose behavior deviates at `192.0.2.141`; `client-a` at `192.0.2.142` and `client-b` at `192.0.2.143` are benign background clients. The capture shares the victim's network namespace, so every client-victim request and response is visible.

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator deviating host
  participant V as Victim nginx
  Note over G,V: learning window, at least 8 s
  A->>V: baseline HTTP requests on port 80
  B->>V: baseline HTTP requests on port 80
  G->>V: baseline HTTP requests on port 80
  Note over G: only the generator changes behavior
  G->>V: deviation traffic after the window
  A->>V: baseline continues
  B->>V: baseline continues
```

The lab separates the learned behavior from the deviation in time. During the learning window the generator, client-a and client-b all use ordinary HTTP requests to victim port 80. After that boundary only the generator changes: either it adds victim port 8080, or it keeps port 80 but increases its request rate. Client-a and client-b never deviate, so per-host rules are exercised against more than one benign host rather than against the generator alone.

The deviation is a behavior shape, not an exploit. nginx answers every request with a small 200 response and executes nothing. The victim listens on both ports for the whole run; what makes port 8080 a deviation is that no host uses it during the learning window.

### In this trace

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator deviating host
  participant V as Victim nginx
  Note over G,V: first 8 s, port 80 only
  A->>V: HTTP GET port 80
  B->>V: HTTP GET port 80
  G->>V: HTTP GET port 80
  loop after the learning window
    G->>V: HTTP GET port 80
    G->>V: HTTP GET port 8080
    A->>V: HTTP GET port 80
    B->>V: HTTP GET port 80
  end
```

The first 8 seconds contain port-80 requests from all three clients and no port-8080 traffic. After that boundary the generator continues its baseline and adds requests to port 8080. Both benign clients stay on port 80.

### References

No public reference found.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && http.request && tcp.dstport == 80", "min": 8, "endpoints": 3, "claim": "the first 8 seconds learn a port-80 baseline from the generator and both benign clients"},
  {"filter": "frame.time_relative < 8 && http.response.code == 200 && ip.src == 192.0.2.140", "min": 4, "claim": "the victim returns real HTTP 200 responses during the learning window"},
  {"filter": "frame.time_relative < 8 && tcp.dstport == 8080", "max": 0, "claim": "no new-port deviation occurs in the first 8 seconds"},
  {"filter": "frame.time_relative >= 8 && http.request && tcp.dstport == 8080 && ip.src == 192.0.2.141", "min": 3, "claim": "after the learning window the generator uses the victim's new port 8080"},
  {"filter": "frame.time_relative >= 8 && http.request && tcp.dstport == 80", "min": 8, "endpoints": 3, "claim": "the generator and both benign clients keep the port-80 baseline after the learning window"},
  {"filter": "frame.time_relative >= 15 && http.request && tcp.dstport == 80", "min": 3, "endpoints": 3, "claim": "all three hosts are still maintaining the port-80 baseline late in the run"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 790 frames (1..10000)
- PASS 'frame.time_relative < 8 && http.request && tcp.dstport == 80' matches 28 frame(s), expected 8..∞; 3 distinct source(s), expected >= 3 [claim: the first 8 seconds learn a port-80 baseline from the generator and both benign clients]
- PASS 'frame.time_relative < 8 && http.response.code == 200 && ip.src == 192.0.2.140' matches 28 frame(s), expected 4..∞ [claim: the victim returns real HTTP 200 responses during the learning window]
- PASS 'frame.time_relative < 8 && tcp.dstport == 8080' matches 0 frame(s), expected 0..0 [claim: no new-port deviation occurs in the first 8 seconds]
- PASS 'frame.time_relative >= 8 && http.request && tcp.dstport == 8080 && ip.src == 192.0.2.141' matches 14 frame(s), expected 3..∞ [claim: after the learning window the generator uses the victim's new port 8080]
- PASS 'frame.time_relative >= 8 && http.request && tcp.dstport == 80' matches 37 frame(s), expected 8..∞; 3 distinct source(s), expected >= 3 [claim: the generator and both benign clients keep the port-80 baseline after the learning window]
- PASS 'frame.time_relative >= 15 && http.request && tcp.dstport == 80' matches 10 frame(s), expected 3..∞; 3 distinct source(s), expected >= 3 [claim: all three hosts are still maintaining the port-80 baseline late in the run]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode new-port"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/new-port.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/new-port.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> new-port`
- **Environment:** `MODE=new-port`, `PCAP=new-port`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/new-port.pcap tcp port 80 or tcp port 8080 or icmp` (network of `service:victim`) |
| client-a | `python:3.12-slim` | `python /lab/baseline_client.py victim new-port client-a` |
| client-b | `python:3.12-slim` | `python /lab/baseline_client.py victim new-port client-b` |
| generator | `python:3.12-slim` | `python /lab/baseline_client.py victim new-port generator` |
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
| [`baseline_client.py`](../baseline_client.py) | `c1d0d06cc3191755…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `b6008a5990d0eab4…` | same |
| [`nginx.conf`](../nginx.conf) | `a96021fb56494bfb…` | same |

Generator output (last 2 lines of [`new-port.generator.log`](new-port.generator.log)):

```text
generator: baseline sent 14 request(s), 0 failed
generator: mode new-port sent 28 request burst(s), 0 failed
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`multi-client-baseline`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> new-port` with the copy as `<lab-dir>`. It regenerates `out/new-port.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
