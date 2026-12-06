# benign-lookalike.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:42:51Z; regenerate with: cyberlab doc <lab> benign-lookalike.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | — |
| Lab | `http-benign2` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:42:47Z |
| Frames | 70 (ether, pcap) |
| Duration | 0.074377 seconds (first packet 2026-12-06 08:42:42.303111 UTC) |
| Size | 9450 bytes |
| SHA-256 | `4ddb90b8bc2a3f3dddd5c2bd80b3bf29241a38ecdff2e54f8be1e0404d256010` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.251`** (lab service `generator`, `cyberlab-attack-us26-b3-g2-http-generator:latest`) talks to **Server `198.51.100.250`** (lab service `victim`, `cyberlab-attack-us26-b3-g2-http-victim:latest`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.251<br/>service generator<br/>cyberlab-attack-us26-b3-g2-http-generator:latest"]
    n1["Server<br/>198.51.100.250<br/>service victim<br/>cyberlab-attack-us26-b3-g2-http-victim:latest"]
  end
  n0 -- "42 frames" --> n1
  n1 -- "28 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.251` | `be:09:53:b3:c3:ba` | `generator` (`cyberlab-attack-us26-b3-g2-http-generator:latest`) | 42 | 28 | Docker, while the lab ran |
| Server | `198.51.100.250` | `4a:40:53:9d:5a:a5` | `victim` (`cyberlab-attack-us26-b3-g2-http-victim:latest`) | 28 | 42 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.250` (`victim`), `198.51.100.251` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## What it contains


### Exchange

21 of 70 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.251
  participant p1 as Server<br/>198.51.100.250
  p0->>p1: [1] 0.000 s TCP 52974 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /extra/q3-report.pdf HTTP/1.1
  p1-->>p0: [6] 0.001 s HTTP HTTP/1.1 200 OK  (application/pdf)
  p0->>p1: [11] 0.011 s TCP 52982 → 80 [SYN]
  p0->>p1: [14] 0.012 s HTTP GET /extra/tools.zip HTTP/1.1
  p1-->>p0: [16] 0.012 s HTTP HTTP/1.1 200 OK  (application/zip)
  p0->>p1: [21] 0.026 s TCP 52992 → 80 [SYN]
  p0->>p1: [24] 0.026 s HTTP GET /extra/hta-faq.html HTTP/1.1
  p1-->>p0: [26] 0.026 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.039 s TCP 53004 → 80 [SYN]
  p0->>p1: [34] 0.039 s HTTP GET /extra/search.html?q=whoami+command+meaning HTT…
  p1-->>p0: [36] 0.040 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [41] 0.051 s TCP 53020 → 80 [SYN]
  p0->>p1: [44] 0.051 s HTTP GET /extra/status.json?cmd=status#amp;format=json HTTP/…
  p1-->>p0: [46] 0.052 s HTTP/JSON HTTP/1.1 200 OK , JSON (application/json)
  p0->>p1: [51] 0.063 s TCP 53024 → 80 [SYN]
  p0->>p1: [54] 0.063 s HTTP POST /login/ HTTP/1.1  (application/x-www-form-urle…
  p1-->>p0: [56] 0.063 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 0.074 s TCP 53038 → 80 [SYN]
  p0->>p1: [64] 0.074 s HTTP GET /extra/report.pdf.html HTTP/1.1
  p1-->>p0: [66] 0.074 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 49 more frame(s) not drawn, 49 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07"]
  y-axis "frames"
  bar [10, 0, 10, 0, 0, 10, 0, 10, 0, 0, 10, 0, 10, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 56
  "HTTP" : 13
  "HTTP/JSON" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:70 bytes:8306
  ip                                     frames:70 bytes:8306
    tcp                                  frames:70 bytes:8306
      http                               frames:14 bytes:4498
        media                            frames:2 bytes:662
        data-text-lines                  frames:4 bytes:1825
        json                             frames:1 bytes:316
        urlencoded-form                  frames:1 bytes:310
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.251       <-> 198.51.100.250            28 4245 bytes      42 4061 bytes      70 8306 bytes     0.000000000         0.0744
```

Packets (first 40 of 70) (`tshark -n -r benign-lookalike.pcap`):

```text
    1   0.000000 198.51.100.251 → 198.51.100.250 TCP 74 52974 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4080807485 TSecr=0 WS=1024
    2   0.000052 198.51.100.250 → 198.51.100.251 TCP 74 80 → 52974 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=313108635 TSecr=4080807485 WS=1024
    3   0.000085 198.51.100.251 → 198.51.100.250 TCP 66 52974 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4080807485 TSecr=313108635
    4   0.000139 198.51.100.251 → 198.51.100.250 HTTP 224 GET /extra/q3-report.pdf HTTP/1.1 
    5   0.000176 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52974 [ACK] Seq=1 Ack=159 Win=65536 Len=0 TSval=313108635 TSecr=4080807485
    6   0.000901 198.51.100.250 → 198.51.100.251 HTTP 334 HTTP/1.1 200 OK  (application/pdf)
    7   0.000931 198.51.100.251 → 198.51.100.250 TCP 66 52974 → 80 [ACK] Seq=159 Ack=269 Win=64512 Len=0 TSval=4080807486 TSecr=313108636
    8   0.001091 198.51.100.251 → 198.51.100.250 TCP 66 52974 → 80 [FIN, ACK] Seq=159 Ack=269 Win=64512 Len=0 TSval=4080807486 TSecr=313108636
    9   0.001207 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52974 [FIN, ACK] Seq=269 Ack=160 Win=65536 Len=0 TSval=313108636 TSecr=4080807486
   10   0.001261 198.51.100.251 → 198.51.100.250 TCP 66 52974 → 80 [ACK] Seq=160 Ack=270 Win=64512 Len=0 TSval=4080807486 TSecr=313108636
   11   0.011395 198.51.100.251 → 198.51.100.250 TCP 74 52982 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4080807496 TSecr=0 WS=1024
   12   0.011450 198.51.100.250 → 198.51.100.251 TCP 74 80 → 52982 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=313108647 TSecr=4080807496 WS=1024
   13   0.011518 198.51.100.251 → 198.51.100.250 TCP 66 52982 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4080807497 TSecr=313108647
   14   0.011570 198.51.100.251 → 198.51.100.250 HTTP 220 GET /extra/tools.zip HTTP/1.1 
   15   0.011594 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52982 [ACK] Seq=1 Ack=155 Win=65536 Len=0 TSval=313108647 TSecr=4080807497
   16   0.012152 198.51.100.250 → 198.51.100.251 HTTP 328 HTTP/1.1 200 OK  (application/zip)
   17   0.012168 198.51.100.251 → 198.51.100.250 TCP 66 52982 → 80 [ACK] Seq=155 Ack=263 Win=64512 Len=0 TSval=4080807497 TSecr=313108647
   18   0.012321 198.51.100.251 → 198.51.100.250 TCP 66 52982 → 80 [FIN, ACK] Seq=155 Ack=263 Win=64512 Len=0 TSval=4080807497 TSecr=313108647
   19   0.012516 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52982 [FIN, ACK] Seq=263 Ack=156 Win=65536 Len=0 TSval=313108648 TSecr=4080807497
   20   0.012538 198.51.100.251 → 198.51.100.250 TCP 66 52982 → 80 [ACK] Seq=156 Ack=264 Win=64512 Len=0 TSval=4080807498 TSecr=313108648
   21   0.026100 198.51.100.251 → 198.51.100.250 TCP 74 52992 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4080807511 TSecr=0 WS=1024
   22   0.026129 198.51.100.250 → 198.51.100.251 TCP 74 80 → 52992 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=313108661 TSecr=4080807511 WS=1024
   23   0.026146 198.51.100.251 → 198.51.100.250 TCP 66 52992 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4080807511 TSecr=313108661
   24   0.026186 198.51.100.251 → 198.51.100.250 HTTP 223 GET /extra/hta-faq.html HTTP/1.1 
   25   0.026202 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52992 [ACK] Seq=1 Ack=158 Win=65536 Len=0 TSval=313108661 TSecr=4080807511
   26   0.026429 198.51.100.250 → 198.51.100.251 HTTP 460 HTTP/1.1 200 OK  (text/html)
   27   0.026460 198.51.100.251 → 198.51.100.250 TCP 66 52992 → 80 [ACK] Seq=158 Ack=395 Win=64512 Len=0 TSval=4080807512 TSecr=313108661
   28   0.026597 198.51.100.251 → 198.51.100.250 TCP 66 52992 → 80 [FIN, ACK] Seq=158 Ack=395 Win=64512 Len=0 TSval=4080807512 TSecr=313108661
   29   0.026677 198.51.100.250 → 198.51.100.251 TCP 66 80 → 52992 [FIN, ACK] Seq=395 Ack=159 Win=65536 Len=0 TSval=313108662 TSecr=4080807512
   30   0.026709 198.51.100.251 → 198.51.100.250 TCP 66 52992 → 80 [ACK] Seq=159 Ack=396 Win=64512 Len=0 TSval=4080807512 TSecr=313108662
   31   0.039145 198.51.100.251 → 198.51.100.250 TCP 74 53004 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=4080807524 TSecr=0 WS=1024
   32   0.039173 198.51.100.250 → 198.51.100.251 TCP 74 80 → 53004 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=313108674 TSecr=4080807524 WS=1024
   33   0.039193 198.51.100.251 → 198.51.100.250 TCP 66 53004 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=4080807524 TSecr=313108674
   34   0.039235 198.51.100.251 → 198.51.100.250 HTTP 247 GET /extra/search.html?q=whoami+command+meaning HTTP/1.1 
   35   0.039251 198.51.100.250 → 198.51.100.251 TCP 66 80 → 53004 [ACK] Seq=1 Ack=182 Win=65536 Len=0 TSval=313108674 TSecr=4080807524
   36   0.039587 198.51.100.250 → 198.51.100.251 HTTP 334 HTTP/1.1 200 OK  (text/html)
   37   0.039632 198.51.100.251 → 198.51.100.250 TCP 66 53004 → 80 [ACK] Seq=182 Ack=269 Win=64512 Len=0 TSval=4080807525 TSecr=313108675
   38   0.039753 198.51.100.251 → 198.51.100.250 TCP 66 53004 → 80 [FIN, ACK] Seq=182 Ack=269 Win=64512 Len=0 TSval=4080807525 TSecr=313108675
   39   0.039856 198.51.100.250 → 198.51.100.251 TCP 66 80 → 53004 [FIN, ACK] Seq=269 Ack=183 Win=65536 Len=0 TSval=313108675 TSecr=4080807525
   40   0.039894 198.51.100.251 → 198.51.100.250 TCP 66 53004 → 80 [ACK] Seq=183 Ack=270 Win=64512 Len=0 TSval=4080807525 TSecr=313108675
… 30 more
```

</details>

## Mechanism

_Not written yet: add `mechanism.md` to the lab (how the attack or protocol works, what this trace shows of it, references), then run `cyberlab doc <lab>`._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 7, "claim": "7 ordinary requests"},
  {"filter": "http.response.code == 200", "min": 5, "claim": "ordinary files served"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 70 frames (1..10000)
- PASS 'http.request' matches 7 frame(s), expected 7..∞ [claim: 7 ordinary requests]
- PASS 'http.response.code == 200' matches 7 frame(s), expected 5..∞ [claim: ordinary files served]
- PASS 'http' matches 14 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-lookalike"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-lookalike.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign-lookalike.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> benign-lookalike`
- **Environment:** `MODE=benign-lookalike`, `PCAP=benign-lookalike`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-lookalike.pcap tcp port 80` (network of `service:victim`) |
| generator | `cyberlab-attack-us26-b3-g2-http-generator:latest` | `victim benign-lookalike` |
| victim | `cyberlab-attack-us26-b3-g2-http-victim:latest` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-g2-http-victim:latest` | `sha256:73e7e4c090bf` | — | linux/arm64 |
| `cyberlab-attack-us26-b3-g2-http-generator:latest` | `sha256:e5626f6797d8` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3dfbcacf9fb0f8d4…` | same |
| [`client/run.sh`](../client/run.sh) | `bc3f55962b4de639…` | same |
| [`site-extra/hta-faq.html`](../site-extra/hta-faq.html) | `612d07f3e82b5b61…` | same |
| [`site-extra/q3-report.pdf`](../site-extra/q3-report.pdf) | `f2fe09167824b591…` | same |
| [`site-extra/report.pdf.html`](../site-extra/report.pdf.html) | `3fc123969712364b…` | same |
| [`site-extra/search.html`](../site-extra/search.html) | `e1dc8ff47def0e19…` | same |
| [`site-extra/status.json`](../site-extra/status.json) | `6489d6d7a33c5d40…` | same |
| [`site-extra/tools.zip`](../site-extra/tools.zip) | `a58cc51d7f3f5a1f…` | same |

Generator output (last 1 lines of [`benign-lookalike.generator.log`](benign-lookalike.generator.log)):

```text
mode benign-lookalike done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-benign2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-lookalike` with the copy as `<lab-dir>`. It regenerates `out/benign-lookalike.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
