# slowloris.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:08:30Z; regenerate with: cyberlab doc <lab> slowloris.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods) |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/) |
| Lab | `http-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:06:47Z |
| Frames | 2400 (ether, pcap) |
| Duration | 11.965963 seconds (first packet 2026-12-05 21:06:30.463239 UTC) |
| Size | 238374 bytes |
| SHA-256 | `a55feb4a26c25cb284ff34e9ec5cc9859cc40a2fbe2cd124c5e1024f9844e886` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.19`** (lab service `generator`, built from `generator-image/`) talks to **Server `203.0.113.18`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.19<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>203.0.113.18<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "1350 frames" --> n1
  n1 -- "1050 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.19` | `3e:e3:81:1f:82:49` | `generator` (built from `generator-image/`) | 1350 | 1050 | Docker, while the lab ran |
| Server | `203.0.113.18` | `02:48:70:5c:49:9f` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 1050 | 1350 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.18` (`victim`), `203.0.113.19` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Endpoint DoS: Service Exhaustion Flood |
| ATT&CK technique | [T1499.003](https://attack.mitre.org/techniques/T1499/003/) | Endpoint DoS: Application Exhaustion Flood (ATT&CK Enterprise, confirmed by fetch_intel.py) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** real slowhttptest (-H slow headers) and slowloris.pl; real GoldenEye (py3); a source-faithful py3 port of HULK (the original is python2). Bounded by timeout so each run ends.

## What it contains

- **Protocol:** HTTP over cleartext TCP/80
- **Made for:** snort-rule-generator (test_rule.sh) for issue #91 batch 2 group G1
- **Mission scope:** HTTP-layer DoS for ATT&CK T1499.002 (slow/partial requests) and T1499.003 (application exhaustion floods), plus benign browsing; for snort-rule-generator

### Exchange

30 of 2400 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.19
  participant p1 as Server<br/>203.0.113.18
  p0->>p1: [1] 0.000 s TCP 35394 → 80 [SYN]
  p0->>p1: [4] 0.002 s TCP GET / HTTP/1.1
  p0->>p1: [6] 0.002 s TCP 35410 → 80 [SYN]
  p0->>p1: [9] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [11] 0.003 s TCP 35412 → 80 [SYN]
  p0->>p1: [14] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [16] 0.003 s TCP 35422 → 80 [SYN]
  p0->>p1: [19] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [21] 0.003 s TCP 35438 → 80 [SYN]
  p0->>p1: [24] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [26] 0.003 s TCP 35452 → 80 [SYN]
  p0->>p1: [29] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [31] 0.003 s TCP 35468 → 80 [SYN]
  p0->>p1: [34] 0.003 s TCP GET / HTTP/1.1
  p0->>p1: [36] 0.003 s TCP 35482 → 80 [SYN]
  p0->>p1: [39] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [41] 0.004 s TCP 35486 → 80 [SYN]
  p0->>p1: [44] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [46] 0.004 s TCP 35502 → 80 [SYN]
  p0->>p1: [49] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [51] 0.004 s TCP 35506 → 80 [SYN]
  p0->>p1: [54] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [56] 0.004 s TCP 35518 → 80 [SYN]
  p0->>p1: [59] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [61] 0.004 s TCP 35528 → 80 [SYN]
  p0->>p1: [64] 0.004 s TCP GET / HTTP/1.1
  p0->>p1: [66] 0.004 s TCP 35540 → 80 [SYN]
  p0->>p1: [69] 0.005 s TCP GET / HTTP/1.1
  p0->>p1: [71] 0.005 s TCP 35544 → 80 [SYN]
  p0->>p1: [74] 0.005 s TCP GET / HTTP/1.1
  Note over p0,p1: 2370 more frame(s) not drawn, 1500 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11", "11.5"]
  y-axis "frames"
  bar [1050, 0, 0, 0, 0, 0, 300, 0, 0, 0, 0, 0, 300, 0, 0, 0, 0, 0, 300, 0, 0, 0, 0, 450]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2400
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2400 bytes:199950
  ip                                     frames:2400 bytes:199950
    tcp                                  frames:2400 bytes:199950
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.19         <-> 203.0.113.18            1050 70 kB        1350 129 kB       2400 199 kB        0.000000000        11.9660
```

Packets (first 40 of 2400) (`tshark -n -r slowloris.pcap`):

```text
    1   0.000000 203.0.113.19 → 203.0.113.18 TCP 74 35394 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509937 TSecr=0 WS=1024
    2   0.000027 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35394 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699514 TSecr=3808509937 WS=1024
    3   0.000046 203.0.113.19 → 203.0.113.18 TCP 66 35394 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509937 TSecr=3485699514
    4   0.002133 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.002159 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35394 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699516 TSecr=3808509939
    6   0.002402 203.0.113.19 → 203.0.113.18 TCP 74 35410 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509940 TSecr=0 WS=1024
    7   0.002425 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35410 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699517 TSecr=3808509940 WS=1024
    8   0.002440 203.0.113.19 → 203.0.113.18 TCP 66 35410 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509940 TSecr=3485699517
    9   0.002537 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   10   0.002549 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35410 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699517 TSecr=3808509940
   11   0.002651 203.0.113.19 → 203.0.113.18 TCP 74 35412 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509940 TSecr=0 WS=1024
   12   0.002664 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35412 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699517 TSecr=3808509940 WS=1024
   13   0.002678 203.0.113.19 → 203.0.113.18 TCP 66 35412 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509940 TSecr=3485699517
   14   0.002750 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   15   0.002757 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35412 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699517 TSecr=3808509940
   16   0.002832 203.0.113.19 → 203.0.113.18 TCP 74 35422 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509940 TSecr=0 WS=1024
   17   0.002844 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35422 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699517 TSecr=3808509940 WS=1024
   18   0.002855 203.0.113.19 → 203.0.113.18 TCP 66 35422 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509940 TSecr=3485699517
   19   0.002919 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   20   0.002928 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35422 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699517 TSecr=3808509940
   21   0.002995 203.0.113.19 → 203.0.113.18 TCP 74 35438 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509940 TSecr=0 WS=1024
   22   0.003005 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35438 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699517 TSecr=3808509940 WS=1024
   23   0.003015 203.0.113.19 → 203.0.113.18 TCP 66 35438 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509940 TSecr=3485699517
   24   0.003079 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   25   0.003086 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35438 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699517 TSecr=3808509940
   26   0.003152 203.0.113.19 → 203.0.113.18 TCP 74 35452 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509940 TSecr=0 WS=1024
   27   0.003162 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35452 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699517 TSecr=3808509940 WS=1024
   28   0.003172 203.0.113.19 → 203.0.113.18 TCP 66 35452 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509940 TSecr=3485699517
   29   0.003229 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   30   0.003237 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35452 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699517 TSecr=3808509940
   31   0.003311 203.0.113.19 → 203.0.113.18 TCP 74 35468 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509941 TSecr=0 WS=1024
   32   0.003320 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35468 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699518 TSecr=3808509941 WS=1024
   33   0.003330 203.0.113.19 → 203.0.113.18 TCP 66 35468 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509941 TSecr=3485699518
   34   0.003387 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   35   0.003393 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35468 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699518 TSecr=3808509941
   36   0.003498 203.0.113.19 → 203.0.113.18 TCP 74 35482 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808509941 TSecr=0 WS=1024
   37   0.003508 203.0.113.18 → 203.0.113.19 TCP 74 80 → 35482 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485699518 TSecr=3808509941 WS=1024
   38   0.003518 203.0.113.19 → 203.0.113.18 TCP 66 35482 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808509941 TSecr=3485699518
   39   0.003582 203.0.113.19 → 203.0.113.18 TCP 295 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   40   0.003588 203.0.113.18 → 203.0.113.19 TCP 66 80 → 35482 [ACK] Seq=1 Ack=230 Win=65536 Len=0 TSval=3485699518 TSecr=3808509941
… 2360 more
```

</details>

## Mechanism: HTTP DoS lab — mechanism

### In this trace

_`mechanism.md` has no `## slowloris.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002 https://attack.mitre.org/techniques/T1499/002/
- ATT&CK T1499.003 https://attack.mitre.org/techniques/T1499/003/
- slowhttptest https://github.com/shekyan/slowhttptest (referer TESTING_PURPOSES_ONLY)
- slowloris.pl https://github.com/llaera/slowloris.pl (MSIE UA, X-a header)
- GoldenEye https://github.com/jseidl/GoldenEye ; HULK https://github.com/grafov/hulk

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame contains \"MSOffice 12\"", "min": 1, "claim": "slowloris.pl sends its distinctive MSIE 7.0 / MSOffice 12 User-Agent"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.18", "min": 50, "claim": "many partial-request connections opened"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2400 frames (1..500000)
- PASS 'frame contains "MSOffice 12"' matches 150 frame(s), expected 1..∞ [claim: slowloris.pl sends its distinctive MSIE 7.0 / MSOffice 12 User-Agent]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.18' matches 150 frame(s), expected 50..∞ [claim: many partial-request connections opened]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode slowloris"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/slowloris.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/slowloris.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools for real segmentation, incomplete requests and header bytes
- **Server/client:** victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- **Command:** `cyberlab run <lab> slowloris`
- **Environment:** `MODE=slowloris`, `PCAP=slowloris`, `CYBERLAB_TIMEOUT=60`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 262144 --immediate-mode -U -w /cap/slowloris.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/http_driver.py slowloris` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g1s-http-dos-generator:latest` | `sha256:798b82a71be0` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `0502a13b01107d2b…` | same |
| [`http_driver.py`](../http_driver.py) | `f29ba3cf129b47cd…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `f6863bbcba590bf1…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/hulk3.py`](../generator-image/src/hulk3.py) | `0ca2b5daef53b476…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 5 lines of [`slowloris.generator.log`](slowloris.generator.log)):

```text
+ timeout 12 perl /opt/tools/slowloris.pl -dns 203.0.113.18 -port 80 -timeout 3 -num 150 || true
Welcome to Slowloris - the low bandwidth, yet greedy and poisonous HTTP client by Laera Loris
Defaulting to a 5 second tcp connection timeout.
Multithreading enabled.
Connecting to 203.0.113.18:80 every 3 seconds with 150 sockets:
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> slowloris` with the copy as `<lab-dir>`. It regenerates `out/slowloris.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
