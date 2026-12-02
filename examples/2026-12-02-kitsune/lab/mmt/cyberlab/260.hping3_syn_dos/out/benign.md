# benign.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T13:52:06Z; regenerate with: cyberlab doc <lab> benign.pcap -->

5 HTTP GETs over normal handshakes; rule 260 stays silent.

| | |
|---|---|
| Mission | a real hping3 SYN flood against one web server, and plain HTTP traffic to the same server, for MMT rule 260 |
| Lab | `260.hping3_syn_dos` |
| Origin | **lab capture** |
| Created | 2026-12-02T13:52:05Z |
| Frames | 60 (ether, pcap) |
| Duration | 2.042347 seconds (first packet 2026-12-02 13:51:58.108292 UTC) |
| Size | 9639 bytes |
| SHA-256 | `5bc949d211044bb1773690f10c099b642a1b621d7d4e2183d81fc5b21dc607f5` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "35 frames" --> n1
  n1 -- "25 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `6e:4e:5e:16:ab:84` | `generator` (built from `generator-image/`) | 35 | 25 | Docker, while the lab ran |
| Server | `172.22.0.1` | `ae:e8:73:70:5b:4e` | `victim` (`nginx:1.27-alpine`) | 25 | 35 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TCP 80
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 260, probe_attrs.sh on tcp.flags tcp.data_offset
- **Mission scope:** hping3 TCP SYN flood against an nginx victim, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune SYN DoS rule 260 needs hping3 traces → attack.pcap, benign.pcap

### Exchange

20 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 36992 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.509 s TCP 36996 → 80 [SYN]
  p0->>p1: [16] 0.509 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.509 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.509 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 1.023 s TCP 37006 → 80 [SYN]
  p0->>p1: [28] 1.023 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 1.023 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 1.023 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 1.532 s TCP 37016 → 80 [SYN]
  p0->>p1: [40] 1.532 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 1.532 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 1.532 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 2.042 s TCP 37024 → 80 [SYN]
  p0->>p1: [52] 2.042 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 2.042 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 2.042 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 40 more frame(s) not drawn, 40 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 50
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:8655
  ip                                     frames:60 bytes:8655
    tcp                                  frames:60 bytes:8655
      http                               frames:10 bytes:4085
        data-text-lines                  frames:5 bytes:3405
          tcp.segments                   frames:5 bytes:3405
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                25 5955 bytes      35 2700 bytes      60 8655 bytes     0.000000000         2.0423
```

Packets (first 40 of 60) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 36992 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736563506 TSecr=0 WS=128
    2   0.000011   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36992 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052900145 TSecr=2736563506 WS=128
    3   0.000019   172.22.0.2 → 172.22.0.1   TCP 66 36992 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736563506 TSecr=4052900145
    4   0.000051   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
    5   0.000055   172.22.0.1 → 172.22.0.2   TCP 66 80 → 36992 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4052900145 TSecr=2736563506
    6   0.000171   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000183   172.22.0.2 → 172.22.0.1   TCP 66 36992 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2736563507 TSecr=4052900146
    8   0.000196   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000200   172.22.0.2 → 172.22.0.1   TCP 66 36992 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736563507 TSecr=4052900146
   10   0.000249   172.22.0.2 → 172.22.0.1   TCP 66 36992 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736563507 TSecr=4052900146
   11   0.000260   172.22.0.1 → 172.22.0.2   TCP 66 80 → 36992 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4052900146 TSecr=2736563507
   12   0.000268   172.22.0.2 → 172.22.0.1   TCP 66 36992 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2736563507 TSecr=4052900146
   13   0.509072   172.22.0.2 → 172.22.0.1   TCP 74 36996 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736564015 TSecr=0 WS=128
   14   0.509094   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36996 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052900654 TSecr=2736564015 WS=128
   15   0.509120   172.22.0.2 → 172.22.0.1   TCP 66 36996 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736564015 TSecr=4052900654
   16   0.509198   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
   17   0.509208   172.22.0.1 → 172.22.0.2   TCP 66 80 → 36996 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4052900655 TSecr=2736564016
   18   0.509345   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.509367   172.22.0.2 → 172.22.0.1   TCP 66 36996 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2736564016 TSecr=4052900655
   20   0.509393   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   0.509405   172.22.0.2 → 172.22.0.1   TCP 66 36996 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736564016 TSecr=4052900655
   22   0.509502   172.22.0.2 → 172.22.0.1   TCP 66 36996 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736564016 TSecr=4052900655
   23   0.509528   172.22.0.1 → 172.22.0.2   TCP 66 80 → 36996 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4052900655 TSecr=2736564016
   24   0.509548   172.22.0.2 → 172.22.0.1   TCP 66 36996 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2736564016 TSecr=4052900655
   25   1.022792   172.22.0.2 → 172.22.0.1   TCP 74 37006 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736564529 TSecr=0 WS=128
   26   1.022810   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37006 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052901168 TSecr=2736564529 WS=128
   27   1.022825   172.22.0.2 → 172.22.0.1   TCP 66 37006 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736564529 TSecr=4052901168
   28   1.022862   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
   29   1.022866   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37006 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4052901168 TSecr=2736564529
   30   1.023006   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   1.023031   172.22.0.2 → 172.22.0.1   TCP 66 37006 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2736564529 TSecr=4052901168
   32   1.023057   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   33   1.023068   172.22.0.2 → 172.22.0.1   TCP 66 37006 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736564529 TSecr=4052901168
   34   1.023164   172.22.0.2 → 172.22.0.1   TCP 66 37006 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2736564530 TSecr=4052901168
   35   1.023196   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37006 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4052901169 TSecr=2736564530
   36   1.023217   172.22.0.2 → 172.22.0.1   TCP 66 37006 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2736564530 TSecr=4052901169
   37   1.532211   172.22.0.2 → 172.22.0.1   TCP 74 37016 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736565039 TSecr=0 WS=128
   38   1.532229   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37016 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052901678 TSecr=2736565039 WS=128
   39   1.532247   172.22.0.2 → 172.22.0.1   TCP 66 37016 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736565039 TSecr=4052901678
   40   1.532301   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1
… 20 more
```

</details>

## Mechanism: hping3 SYN flood

**Who is who:** the attacker is the lab's `generator` service (hping3 on Debian); the victim is the `victim` service (nginx on port 80). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, hping3 -S)
  participant V as Victim (nginx :80)
  loop 3000 times, every 1 ms
    A->>V: SYN (20-byte TCP header, no options, window 64)
    V-->>A: SYN, ACK (half-open connection)
    A->>V: RST (the attacker's kernel knows no such connection)
  end
```

A SYN flood fills the victim's backlog of half-open connections. hping3 builds the TCP header itself: by default it carries no TCP options (window 64), while every SYN a normal operating system sends carries at least an MSS option. The rate and the bare header are what a detector keys on.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (curl)
  participant V as Victim
  loop 5 times
    C->>V: SYN with options, GET /
    V-->>C: 200 OK
  end
```

### References

- https://linux.die.net/man/8/hping3
- https://www.rfc-editor.org/rfc/rfc4987

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 5},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags == 0x002 && tcp.hdr_len == 20", "max": 0, "claim": "every SYN carries options (kernel stack)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..10000)
- PASS 'http.request' matches 5 frame(s), expected 5..∞
- PASS 'http' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags == 0x002 && tcp.hdr_len == 20' matches 0 frame(s), expected 0..0 [claim: every SYN carries options (kernel stack)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule depends on a rate and on hping3's real header layout
- **Server/client:** nginx:1.27-alpine victim; debian:bookworm-slim + apt hping3, curl generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| `cyberlab-260hping3_syn_dos-generator:latest` | `sha256:b46d410828f6` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `debian:bookworm-slim` | `sha256:734a72b3d614` | `debian@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `9d7bc9f5ba0d6800…` | same |
| [`gen.sh`](../gen.sh) | `0f9144b25c7759f1…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `eec23cff3fdf828d…` | same |

Generator output (last 5 lines of [`benign.generator.log`](benign.generator.log)):

```text
GET 1 200
GET 2 200
GET 3 200
GET 4 200
GET 5 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`260.hping3_syn_dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
