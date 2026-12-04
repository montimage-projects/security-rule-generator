# new-peer-benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:22:11Z; regenerate with: cyberlab doc <lab> new-peer-benign.pcap -->

The same hosts and pacing, with client-b in the baseline from the start, so no host pair is new after the window.

| | |
|---|---|
| Mission | baseline learning window followed by a first contact from a new peer |
| Standards | none: behavior-shape evidence for baseline-learning rules, not a specific attack. |
| Lab | `new-peer` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:22:10Z |
| Frames | 650 (ether, pcap) |
| Duration | 17.765350 seconds (first packet 2026-12-04 11:21:47.069687 UTC) |
| Size | 70289 bytes |
| SHA-256 | `79da32b0d0863d610ef783f4899480b13936fcf92d802c05215fa2c2fe892302` |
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
  n1 -- "140 frames" --> n0
  n0 -- "140 frames" --> n1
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
| Victim | `192.0.2.140` | `ba:9e:ff:7a:b9:02` | `victim` (`nginx:1.27-alpine`) | 325 | 325 | `Roles:` line in mechanism.md |
| Generator | `192.0.2.141` | `06:c0:ec:21:12:6c` | `generator` (`python:3.12-slim`) | 140 | 140 | `Roles:` line in mechanism.md |
| Client-a | `192.0.2.142` | `ce:46:c1:51:81:ec` | `client-a` (`python:3.12-slim`) | 100 | 100 | `Roles:` line in mechanism.md |
| Client-b | `192.0.2.143` | `ba:c0:d5:83:40:8e` | `client-b` (`python:3.12-slim`) | 85 | 85 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: behavior-shape evidence for baseline-learning rules, not a specific attack.

**Method followed:** a copy of the `multi-client-baseline` template with two modes: real nginx and real Python clients generate the traffic; in `new-peer` client-b stays silent for the startup plus the 8-second learning window and then connects, in `new-peer-benign` it keeps the baseline from the start.

## What it contains

- **Protocol:** cleartext HTTP/1.1 over TCP port 80.
- **Made for:** `montimage-projects/security-rule-generator` rule 297 (`examples/2026-12-04-learn-then-detect/mmt-rules/297.new_peer.xml`), a baseline-learning rule that flags a TCP SYN between two hosts that never connected during the learning window.
- **Mission scope:** one victim web server, one generator and two clients on an internal TEST-NET Docker network; the generator and client-a learn a cleartext HTTP baseline, and client-b first connects only after the learning window.

### Exchange

30 of 650 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client-a<br/>192.0.2.142
  participant p1 as Victim<br/>192.0.2.140
  participant p2 as Client-b<br/>192.0.2.143
  participant p3 as Generator<br/>192.0.2.141
  p0->>p1: [1] 0.000 s TCP 58212 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p2->>p1: [11] 0.187 s TCP 48908 → 80 [SYN]
  p2->>p1: [14] 0.187 s HTTP GET / HTTP/1.1
  p1->>p2: [16] 0.187 s HTTP HTTP/1.1 200 OK
  p3->>p1: [21] 0.753 s TCP 48828 → 80 [SYN]
  p3->>p1: [24] 0.753 s HTTP GET / HTTP/1.1
  p1->>p3: [26] 0.753 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.873 s TCP 58220 → 80 [SYN]
  p0->>p1: [34] 0.874 s HTTP GET / HTTP/1.1
  p1->>p0: [36] 0.874 s HTTP HTTP/1.1 200 OK
  p2->>p1: [41] 1.265 s TCP 48924 → 80 [SYN]
  p2->>p1: [44] 1.265 s HTTP GET / HTTP/1.1
  p1->>p2: [46] 1.265 s HTTP HTTP/1.1 200 OK
  p3->>p1: [51] 1.333 s TCP 48832 → 80 [SYN]
  p3->>p1: [54] 1.333 s HTTP GET / HTTP/1.1
  p1->>p3: [56] 1.333 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.773 s TCP 58234 → 80 [SYN]
  p0->>p1: [64] 1.774 s HTTP GET / HTTP/1.1
  p1->>p0: [66] 1.774 s HTTP HTTP/1.1 200 OK
  p3->>p1: [71] 1.933 s TCP 48834 → 80 [SYN]
  p3->>p1: [74] 1.933 s HTTP GET / HTTP/1.1
  p1->>p3: [76] 1.933 s HTTP HTTP/1.1 200 OK
  p2->>p1: [81] 2.365 s TCP 48926 → 80 [SYN]
  p2->>p1: [84] 2.365 s HTTP GET / HTTP/1.1
  p1->>p2: [86] 2.365 s HTTP HTTP/1.1 200 OK
  p3->>p1: [91] 2.533 s TCP 48850 → 80 [SYN]
  p3->>p1: [94] 2.533 s HTTP GET / HTTP/1.1
  p1->>p3: [96] 2.533 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 620 more frame(s) not drawn, 455 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17"]
  y-axis "frames"
  bar [40, 40, 30, 40, 40, 30, 40, 40, 40, 30, 40, 30, 40, 40, 30, 40, 40, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 520
  "HTTP" : 130
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:650 bytes:59865
  ip                                     frames:650 bytes:59865
    tcp                                  frames:650 bytes:59865
      http                               frames:130 bytes:24505
        data                             frames:65 bytes:14625
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.141          <-> 192.0.2.140              140 13 kB         140 11 kB         280 25 kB         0.752531000        16.1811
192.0.2.142          <-> 192.0.2.140              100 9940 bytes     100 8480 bytes     200 18 kB         0.000000000        17.0736
192.0.2.143          <-> 192.0.2.140               85 8449 bytes      85 7208 bytes     170 15 kB         0.186575000        17.5788
```

Packets (first 40 of 650) (`tshark -n -r new-peer-benign.pcap`):

```text
    1   0.000000  192.0.2.142 → 192.0.2.140  TCP 74 58212 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946380587 TSecr=0 WS=128
    2   0.000017  192.0.2.140 → 192.0.2.142  TCP 74 80 → 58212 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715313696 TSecr=946380587 WS=128
    3   0.000033  192.0.2.142 → 192.0.2.140  TCP 66 58212 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946380587 TSecr=3715313696
    4   0.000069  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
    5   0.000075  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58212 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715313696 TSecr=946380587
    6   0.000179  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
    7   0.000199  192.0.2.142 → 192.0.2.140  TCP 66 58212 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946380587 TSecr=3715313696
    8   0.000224  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58212 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715313696 TSecr=946380587
    9   0.000239  192.0.2.142 → 192.0.2.140  TCP 66 58212 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946380587 TSecr=3715313696
   10   0.000245  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58212 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715313696 TSecr=946380587
   11   0.186575  192.0.2.143 → 192.0.2.140  TCP 74 48908 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=140192536 TSecr=0 WS=128
   12   0.186595  192.0.2.140 → 192.0.2.143  TCP 74 80 → 48908 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=553999791 TSecr=140192536 WS=128
   13   0.186615  192.0.2.143 → 192.0.2.140  TCP 66 48908 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=140192536 TSecr=553999791
   14   0.186664  192.0.2.143 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   15   0.186672  192.0.2.140 → 192.0.2.143  TCP 66 80 → 48908 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=553999791 TSecr=140192536
   16   0.186803  192.0.2.140 → 192.0.2.143  HTTP 225 HTTP/1.1 200 OK 
   17   0.186823  192.0.2.143 → 192.0.2.140  TCP 66 48908 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=140192537 TSecr=553999792
   18   0.186860  192.0.2.140 → 192.0.2.143  TCP 66 80 → 48908 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=553999792 TSecr=140192537
   19   0.186916  192.0.2.143 → 192.0.2.140  TCP 66 48908 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=140192537 TSecr=553999792
   20   0.186936  192.0.2.140 → 192.0.2.143  TCP 66 80 → 48908 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=553999792 TSecr=140192537
   21   0.752531  192.0.2.141 → 192.0.2.140  TCP 74 48828 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=503372622 TSecr=0 WS=128
   22   0.752546  192.0.2.140 → 192.0.2.141  TCP 74 80 → 48828 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3563506770 TSecr=503372622 WS=128
   23   0.752559  192.0.2.141 → 192.0.2.140  TCP 66 48828 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=503372622 TSecr=3563506770
   24   0.752600  192.0.2.141 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   25   0.752605  192.0.2.140 → 192.0.2.141  TCP 66 80 → 48828 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3563506770 TSecr=503372622
   26   0.752698  192.0.2.140 → 192.0.2.141  HTTP 225 HTTP/1.1 200 OK 
   27   0.752716  192.0.2.141 → 192.0.2.140  TCP 66 48828 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=503372622 TSecr=3563506770
   28   0.752827  192.0.2.140 → 192.0.2.141  TCP 66 80 → 48828 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3563506771 TSecr=503372622
   29   0.752900  192.0.2.141 → 192.0.2.140  TCP 66 48828 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=503372623 TSecr=3563506771
   30   0.752912  192.0.2.140 → 192.0.2.141  TCP 66 80 → 48828 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3563506771 TSecr=503372623
   31   0.873426  192.0.2.142 → 192.0.2.140  TCP 74 58220 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=946381460 TSecr=0 WS=128
   32   0.873449  192.0.2.140 → 192.0.2.142  TCP 74 80 → 58220 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3715314569 TSecr=946381460 WS=128
   33   0.873470  192.0.2.142 → 192.0.2.140  TCP 66 58220 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=946381460 TSecr=3715314569
   34   0.873510  192.0.2.142 → 192.0.2.140  HTTP 152 GET / HTTP/1.1 
   35   0.873517  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58220 [ACK] Seq=1 Ack=87 Win=65152 Len=0 TSval=3715314569 TSecr=946381460
   36   0.873616  192.0.2.140 → 192.0.2.142  HTTP 225 HTTP/1.1 200 OK 
   37   0.873636  192.0.2.142 → 192.0.2.140  TCP 66 58220 → 80 [ACK] Seq=87 Ack=160 Win=64128 Len=0 TSval=946381460 TSecr=3715314569
   38   0.873668  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58220 [FIN, ACK] Seq=160 Ack=87 Win=65152 Len=0 TSval=3715314569 TSecr=946381460
   39   0.873720  192.0.2.142 → 192.0.2.140  TCP 66 58220 → 80 [FIN, ACK] Seq=87 Ack=161 Win=64128 Len=0 TSval=946381460 TSecr=3715314569
   40   0.873743  192.0.2.140 → 192.0.2.142  TCP 66 80 → 58220 [ACK] Seq=161 Ack=88 Win=65152 Len=0 TSval=3715314570 TSecr=946381460
… 610 more
```

</details>

## Mechanism: multi-client baseline, then a first contact from a new peer

**Who is who:** the `victim` is nginx at `192.0.2.140` on TCP port 80; the `generator` at `192.0.2.141` and `client-a` at `192.0.2.142` keep the baseline; `client-b` at `192.0.2.143` is the new peer. The capture shares the victim's network namespace, so every client-victim request and response is visible.

This lab is a copy of the `multi-client-baseline` template (cyberlab #32) whose `baseline_client.py` gains two modes and drops the template's four: only the start time of client-b changes. Nothing else differs: same images, addresses, pacing (generator every 0.6 s, client-a every 0.9 s, client-b every 1.1 s) and capture filter.

### In this trace

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator benign host
  participant V as Victim nginx
  loop whole run
    A->>V: HTTP GET port 80
    B->>V: HTTP GET port 80
    G->>V: HTTP GET port 80
  end
```

### References

No public reference found.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && http.request && tcp.dstport == 80", "min": 8, "claim": "the first 8 seconds learn the same port-80 baseline"},
  {"filter": "frame.time_relative < 8 && http.request && ip.src == 192.0.2.143", "min": 3, "claim": "client-b is part of the baseline from the start"},
  {"filter": "frame.time_relative >= 8 && http.request && ip.src == 192.0.2.143", "min": 3, "claim": "client-b keeps the baseline after the window"},
  {"filter": "tcp.dstport == 8080", "max": 0, "claim": "no new port is used"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 650 frames (1..10000)
- PASS 'frame.time_relative < 8 && http.request && tcp.dstport == 80' matches 30 frame(s), expected 8..∞ [claim: the first 8 seconds learn the same port-80 baseline]
- PASS 'frame.time_relative < 8 && http.request && ip.src == 192.0.2.143' matches 8 frame(s), expected 3..∞ [claim: client-b is part of the baseline from the start]
- PASS 'frame.time_relative >= 8 && http.request && ip.src == 192.0.2.143' matches 9 frame(s), expected 3..∞ [claim: client-b keeps the baseline after the window]
- PASS 'tcp.dstport == 8080' matches 0 frame(s), expected 0..0 [claim: no new port is used]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode new-peer-benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/new-peer-benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/new-peer-benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> new-peer-benign`
- **Environment:** `MODE=new-peer-benign`, `PCAP=new-peer-benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/new-peer-benign.pcap tcp port 80 or tcp port 8080 or icmp` (network of `service:victim`) |
| client-a | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer-benign client-a` |
| client-b | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer-benign client-b` |
| generator | `python:3.12-slim` | `python /lab/baseline_client.py victim new-peer-benign generator` |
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

Generator output (last 2 lines of [`new-peer-benign.generator.log`](new-peer-benign.generator.log)):

```text
generator: baseline sent 14 request(s), 0 failed
generator: mode new-peer-benign sent 28 request burst(s), 0 failed
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`new-peer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> new-peer-benign` with the copy as `<lab-dir>`. It regenerates `out/new-peer-benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
