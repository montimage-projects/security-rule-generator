# rate-spike.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:17:52Z; regenerate with: cyberlab doc <lab> rate-spike.pcap -->

An 8-second learning window with baseline-rate HTTP traffic from the generator and both benign clients, followed by a generator rate spike above the learned rate while the benign clients continue.

| | |
|---|---|
| Mission | baseline learning windows followed by per-host peer-port and rate deviations |
| Standards | none: behavior-shape evidence for baseline-learning rules, not a specific attack. |
| Lab | `multi-client-baseline` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:17:50Z |
| Frames | 1050 (ether, pcap) |
| Duration | 18.029671 seconds (first packet 2026-12-04 11:17:27.435755 UTC) |
| Size | 113799 bytes |
| SHA-256 | `952083f7ed05737f45415415efcbc5d6522a25e82d84d6a7a62e6d1275ff05f3` |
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
  n1 -- "340 frames" --> n0
  n0 -- "340 frames" --> n1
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
| Victim | `192.0.2.140` | `4e:24:d1:b4:44:c1` | `victim` (`nginx:1.27-alpine`) | 525 | 525 | `Roles:` line in mechanism.md |
| Generator | `192.0.2.141` | `e6:71:d5:2c:02:e0` | `generator` (`python:3.12-slim`) | 340 | 340 | `Roles:` line in mechanism.md |
| Client-a | `192.0.2.142` | `86:2e:9f:80:f7:3a` | `client-a` (`python:3.12-slim`) | 100 | 100 | `Roles:` line in mechanism.md |
| Client-b | `192.0.2.143` | `aa:81:3e:22:03:b4` | `client-b` (`python:3.12-slim`) | 85 | 85 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: behavior-shape evidence for baseline-learning rules, not a specific attack.

**Method followed:** real containers generate the traffic. nginx serves both ports; two Python clients remain benign throughout; the generator keeps an 8-second port-80 learning window before adding port 8080 or increasing its request rate, with benign twin modes that never deviate.

## What it contains

- **Protocol:** cleartext HTTP/1.1 over TCP ports 80 and 8080.
- **Made for:** `montimage-projects/security-rule-generator` baseline-learning rules that learn per-host behavior and then detect a new peer or port, or a rate above the learned baseline.
- **Mission scope:** one victim web server, one deviating generator and two benign clients on an internal TEST-NET Docker network; all three clients first learn a cleartext HTTP baseline, then only the generator deviates.

### Exchange

30 of 1050 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client-a<br/>192.0.2.142
  participant p1 as Victim<br/>192.0.2.140
  participant p2 as Client-b<br/>192.0.2.143
  participant p3 as Generator<br/>192.0.2.141
  p0->>p1: [1] 0.000 s TCP 38294 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p2->>p1: [11] 0.457 s TCP 60398 → 80 [SYN]
  p2->>p1: [14] 0.457 s HTTP GET / HTTP/1.1
  p1->>p2: [16] 0.457 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.882 s TCP 38298 → 80 [SYN]
  p0->>p1: [24] 0.882 s HTTP GET / HTTP/1.1
  p1->>p0: [26] 0.882 s HTTP HTTP/1.1 200 OK
  p3->>p1: [31] 1.271 s TCP 57438 → 80 [SYN]
  p3->>p1: [34] 1.271 s HTTP GET / HTTP/1.1
  p1->>p3: [36] 1.271 s HTTP HTTP/1.1 200 OK
  p2->>p1: [41] 1.529 s TCP 60404 → 80 [SYN]
  p2->>p1: [44] 1.530 s HTTP GET / HTTP/1.1
  p1->>p2: [46] 1.530 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.783 s TCP 38304 → 80 [SYN]
  p0->>p1: [54] 1.783 s HTTP GET / HTTP/1.1
  p1->>p0: [56] 1.783 s HTTP HTTP/1.1 200 OK
  p3->>p1: [61] 1.853 s TCP 57454 → 80 [SYN]
  p3->>p1: [64] 1.853 s HTTP GET / HTTP/1.1
  p1->>p3: [66] 1.854 s HTTP HTTP/1.1 200 OK
  p3->>p1: [71] 2.452 s TCP 57468 → 80 [SYN]
  p3->>p1: [74] 2.452 s HTTP GET / HTTP/1.1
  p1->>p3: [76] 2.452 s HTTP HTTP/1.1 200 OK
  p2->>p1: [81] 2.629 s TCP 60414 → 80 [SYN]
  p2->>p1: [84] 2.629 s HTTP GET / HTTP/1.1
  p1->>p2: [86] 2.630 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 2.682 s TCP 38312 → 80 [SYN]
  p0->>p1: [94] 2.682 s HTTP GET / HTTP/1.1
  p1->>p0: [96] 2.682 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 1020 more frame(s) not drawn, 735 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [30, 40, 30, 40, 40, 30, 30, 40, 40, 60, 80, 90, 90, 80, 90, 90, 80, 60, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 840
  "HTTP" : 210
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1050 bytes:96975
  ip                                     frames:1050 bytes:96975
    tcp                                  frames:1050 bytes:96975
      http                               frames:210 bytes:39855
        data                             frames:105 bytes:23625
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.141          <-> 192.0.2.140              340 33 kB         340 29 kB         680 62 kB         1.270889000        16.3324
192.0.2.142          <-> 192.0.2.140              100 9940 bytes     100 8480 bytes     200 18 kB         0.000000000        17.0830
192.0.2.143          <-> 192.0.2.140               85 8449 bytes      85 7208 bytes     170 15 kB         0.456586000        17.5731
```

Packets (first 40 of 1050) (`tshark -n -r rate-spike.pcap`):

```text
    1   0.000000  192.0.2.142 → 192.0.2.140  TCP 74 38294 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946120953 TSecr=0 WS=128
    2   0.000012  192.0.2.140 → 192.0.2.142  TCP 74 80 → 38294 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715054062 TSecr=946120953 WS=128
    3   0.000023  192.0.2.142 → 192.0.2.140  TCP 66 38294 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946120953 TSecr=3715054062
    4   0.000047  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
    5   0.000050  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38294 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715054062 TSecr=946120953
    6   0.000135  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
    7   0.000147  192.0.2.142 → 192.0.2.140  TCP 66 38294 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946120953 TSecr=3715054062
    8   0.000167  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38294 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715054062 TSecr=946120953
    9   0.000198  192.0.2.142 → 192.0.2.140  TCP 66 38294 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946120953 TSecr=3715054062
   10   0.000206  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38294 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715054062 TSecr=946120953
   11   0.456586  192.0.2.143 → 192.0.2.140  TCP 74 60398 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=139933172 TSecr=0 WS=128
   12   0.456598  192.0.2.140 → 192.0.2.143  TCP 74 80 → 60398 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=553740427 TSecr=139933172 WS=128
   13   0.456609  192.0.2.143 → 192.0.2.140  TCP 66 60398 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=139933172 TSecr=553740427
   14   0.456636  192.0.2.143 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   15   0.456640  192.0.2.140 → 192.0.2.143  TCP 66 80 → 60398 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=553740427 TSecr=139933172
   16   0.456714  192.0.2.140 → 192.0.2.143  HTTP 225 HTTP/1.1 200 OK 
   17   0.456726  192.0.2.143 → 192.0.2.140  TCP 66 60398 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=139933173 TSecr=553740428
   18   0.456746  192.0.2.140 → 192.0.2.143  TCP 66 80 → 60398 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=553740428 TSecr=139933173
   19   0.456759  192.0.2.143 → 192.0.2.140  TCP 66 60398 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=139933173 TSecr=553740428
   20   0.456763  192.0.2.140 → 192.0.2.143  TCP 66 80 → 60398 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=553740428 TSecr=139933173
   21   0.881767  192.0.2.142 → 192.0.2.140  TCP 74 38298 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946121835 TSecr=0 WS=128
   22   0.881787  192.0.2.140 → 192.0.2.142  TCP 74 80 → 38298 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715054944 TSecr=946121835 WS=128
   23   0.881801  192.0.2.142 → 192.0.2.140  TCP 66 38298 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946121835 TSecr=3715054944
   24   0.881836  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   25   0.881839  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38298 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715054944 TSecr=946121835
   26   0.882026  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
   27   0.882041  192.0.2.142 → 192.0.2.140  TCP 66 38298 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946121835 TSecr=3715054944
   28   0.882073  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38298 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715054944 TSecr=946121835
   29   0.882249  192.0.2.142 → 192.0.2.140  TCP 66 38298 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946121835 TSecr=3715054944
   30   0.882267  192.0.2.140 → 192.0.2.142  TCP 66 80 → 38298 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715054944 TSecr=946121835
   31   1.270889  192.0.2.141 → 192.0.2.140  TCP 74 57438 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=503113507 TSecr=0 WS=128
   32   1.270902  192.0.2.140 → 192.0.2.141  TCP 74 80 → 57438 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3563247655 TSecr=503113507 WS=128
   33   1.270913  192.0.2.141 → 192.0.2.140  TCP 66 57438 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=503113507 TSecr=3563247655
   34   1.270937  192.0.2.141 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   35   1.270940  192.0.2.140 → 192.0.2.141  TCP 66 80 → 57438 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3563247655 TSecr=503113507
   36   1.271015  192.0.2.140 → 192.0.2.141  HTTP 225 HTTP/1.1 200 OK 
   37   1.271025  192.0.2.141 → 192.0.2.140  TCP 66 57438 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=503113507 TSecr=3563247655
   38   1.271043  192.0.2.140 → 192.0.2.141  TCP 66 80 → 57438 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3563247655 TSecr=503113507
   39   1.271086  192.0.2.141 → 192.0.2.140  TCP 66 57438 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=503113507 TSecr=3563247655
   40   1.271094  192.0.2.140 → 192.0.2.141  TCP 66 80 → 57438 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3563247655 TSecr=503113507
… 1010 more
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
  Note over G,V: first 8 s, baseline rate
  A->>V: paced HTTP GET port 80
  B->>V: paced HTTP GET port 80
  G->>V: paced HTTP GET port 80
  loop after the learning window
    G->>V: rapid HTTP GET port 80
    A->>V: paced HTTP GET port 80
    B->>V: paced HTTP GET port 80
  end
```

The generator first sends at the same baseline rate it uses in the benign twin. After the learning window it shortens its interval sharply while the two benign clients keep their slower pacing. The expectations compare the generator's rate in 5-second windows before and after the boundary.

### References

No public reference found.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && http.request && tcp.dstport == 80", "min": 8, "endpoints": 3, "claim": "the first 8 seconds learn a rate baseline from the generator and both benign clients"},
  {"filter": "frame.time_relative < 8 && http.response.code == 200 && ip.src == 192.0.2.140", "min": 4, "claim": "the victim returns real HTTP 200 responses during the learning window"},
  {"filter": "frame.time_relative < 8 && http.request && ip.src == 192.0.2.141", "window": 5, "max": 13, "claim": "the generator stays at the learned baseline rate in every 5-second window before 8 seconds"},
  {"filter": "frame.time_relative >= 8 && http.request && ip.src == 192.0.2.141", "window": 5, "min": 18, "claim": "after the learning window the generator spikes above the learned rate in a 5-second window"},
  {"filter": "frame.time_relative >= 8 && http.request && tcp.dstport == 80", "min": 8, "endpoints": 3, "claim": "both benign clients keep sending baseline traffic while the generator spikes"},
  {"filter": "frame.time_relative >= 15 && http.request && tcp.dstport == 80", "min": 3, "endpoints": 3, "claim": "all three hosts are still maintaining the port-80 baseline late in the run"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1050 frames (1..10000)
- PASS 'frame.time_relative < 8 && http.request && tcp.dstport == 80' matches 28 frame(s), expected 8..∞; 3 distinct source(s), expected >= 3 [claim: the first 8 seconds learn a rate baseline from the generator and both benign clients]
- PASS 'frame.time_relative < 8 && http.response.code == 200 && ip.src == 192.0.2.140' matches 28 frame(s), expected 4..∞ [claim: the victim returns real HTTP 200 responses during the learning window]
- PASS 'frame.time_relative < 8 && http.request && ip.src == 192.0.2.141' matches 12 frame(s), at most 9 in any 5 s window, expected 0..13 in 5 s [claim: the generator stays at the learned baseline rate in every 5-second window before 8 seconds]
- PASS 'frame.time_relative >= 8 && http.request && ip.src == 192.0.2.141' matches 56 frame(s), at most 34 in any 5 s window, expected 18..∞ in 5 s [claim: after the learning window the generator spikes above the learned rate in a 5-second window]
- PASS 'frame.time_relative >= 8 && http.request && tcp.dstport == 80' matches 77 frame(s), expected 8..∞; 3 distinct source(s), expected >= 3 [claim: both benign clients keep sending baseline traffic while the generator spikes]
- PASS 'frame.time_relative >= 15 && http.request && tcp.dstport == 80' matches 24 frame(s), expected 3..∞; 3 distinct source(s), expected >= 3 [claim: all three hosts are still maintaining the port-80 baseline late in the run]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode rate-spike"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/rate-spike.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/rate-spike.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> rate-spike`
- **Environment:** `MODE=rate-spike`, `PCAP=rate-spike`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/rate-spike.pcap tcp port 80 or tcp port 8080 or icmp` (network of `service:victim`) |
| client-a | `python:3.12-slim` | `python /lab/baseline_client.py victim rate-spike client-a` |
| client-b | `python:3.12-slim` | `python /lab/baseline_client.py victim rate-spike client-b` |
| generator | `python:3.12-slim` | `python /lab/baseline_client.py victim rate-spike generator` |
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

Generator output (last 2 lines of [`rate-spike.generator.log`](rate-spike.generator.log)):

```text
generator: baseline sent 14 request(s), 0 failed
generator: mode rate-spike sent 68 request burst(s), 0 failed
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`multi-client-baseline`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> rate-spike` with the copy as `<lab-dir>`. It regenerates `out/rate-spike.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
