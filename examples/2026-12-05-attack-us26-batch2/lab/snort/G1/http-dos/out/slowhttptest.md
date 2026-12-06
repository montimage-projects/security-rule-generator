# slowhttptest.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:08:30Z; regenerate with: cyberlab doc <lab> slowhttptest.pcap -->

; slowloris.pcap; goldeneye.pcap; hulk.pcap; benign.pcap.

| | |
|---|---|
| Mission | lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods) |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/) |
| Lab | `http-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:03:12Z |
| Frames | 2046 (ether, pcap) |
| Duration | 11.001629 seconds (first packet 2026-12-05 21:02:57.016117 UTC) |
| Size | 245981 bytes |
| SHA-256 | `ae4dfae4bfaf5019e3955b036fff54c454cb259fb45176c22c243554af352486` |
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
  n0 -- "1227 frames" --> n1
  n1 -- "819 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.19` | `d6:58:05:69:f6:be` | `generator` (built from `generator-image/`) | 1227 | 819 | Docker, while the lab ran |
| Server | `203.0.113.18` | `7e:d2:63:c7:e9:77` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 819 | 1227 | Docker, while the lab ran |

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

30 of 2046 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.19
  participant p1 as Server<br/>203.0.113.18
  p0->>p1: [1] 0.000 s TCP 43186 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 43196 → 80 [SYN]
  p0->>p1: [7] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [9] 0.000 s TCP GET / HTTP/1.1
  p1-->>p0: [11] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [13] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [15] 0.010 s TCP 43212 → 80 [SYN]
  p0->>p1: [19] 0.010 s TCP GET / HTTP/1.1
  p0->>p1: [23] 0.020 s TCP 43216 → 80 [SYN]
  p0->>p1: [26] 0.021 s TCP GET / HTTP/1.1
  p0->>p1: [28] 0.031 s TCP 43224 → 80 [SYN]
  p0->>p1: [31] 0.031 s TCP GET / HTTP/1.1
  p0->>p1: [33] 0.041 s TCP 43230 → 80 [SYN]
  p0->>p1: [36] 0.041 s TCP GET / HTTP/1.1
  p0->>p1: [38] 0.051 s TCP 43236 → 80 [SYN]
  p0->>p1: [41] 0.051 s TCP GET / HTTP/1.1
  p0->>p1: [43] 0.061 s TCP 43244 → 80 [SYN]
  p0->>p1: [46] 0.061 s TCP GET / HTTP/1.1
  p0->>p1: [48] 0.071 s TCP 43246 → 80 [SYN]
  p0->>p1: [51] 0.072 s TCP GET / HTTP/1.1
  p0->>p1: [53] 0.082 s TCP 43248 → 80 [SYN]
  p0->>p1: [56] 0.082 s TCP GET / HTTP/1.1
  p0->>p1: [58] 0.092 s TCP 43262 → 80 [SYN]
  p0->>p1: [61] 0.092 s TCP GET / HTTP/1.1
  p0->>p1: [63] 0.102 s TCP 43272 → 80 [SYN]
  p0->>p1: [66] 0.102 s TCP GET / HTTP/1.1
  p0->>p1: [68] 0.112 s TCP 43278 → 80 [SYN]
  p0->>p1: [71] 0.112 s TCP GET / HTTP/1.1
  p0->>p1: [73] 0.122 s TCP 43288 → 80 [SYN]
  p0->>p1: [76] 0.123 s TCP GET / HTTP/1.1
  Note over p0,p1: 2016 more frame(s) not drawn, 1429 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11"]
  y-axis "frames"
  bar [262, 240, 245, 240, 25, 0, 10, 0, 0, 0, 0, 3, 9, 0, 0, 0, 0, 4, 8, 3, 397, 7, 593]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2038
  "HTTP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2046 bytes:213221
  ip                                     frames:2046 bytes:213221
    tcp                                  frames:2046 bytes:213221
      http                               frames:8 bytes:4280
        data-text-lines                  frames:4 bytes:2724
          tcp.segments                   frames:4 bytes:2724
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.19         <-> 203.0.113.18             819 59 kB        1227 154 kB       2046 213 kB        0.000000000        11.0016
```

Packets (first 40 of 2046) (`tshark -n -r slowhttptest.pcap`):

```text
    1   0.000000 203.0.113.19 → 203.0.113.18 TCP 74 43186 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296490 TSecr=0 WS=1024
    2   0.000018 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43186 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486067 TSecr=3808296490 WS=1024
    3   0.000029 203.0.113.19 → 203.0.113.18 TCP 66 43186 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296490 TSecr=3485486067
    4   0.000054 203.0.113.19 → 203.0.113.18 TCP 74 43196 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296490 TSecr=0 WS=1024
    5   0.000057 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43196 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486067 TSecr=3808296490 WS=1024
    6   0.000061 203.0.113.19 → 203.0.113.18 TCP 66 43196 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296490 TSecr=3485486067
    7   0.000129 203.0.113.19 → 203.0.113.18 HTTP 389 GET / HTTP/1.1 
    8   0.000135 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43186 [ACK] Seq=1 Ack=324 Win=65536 Len=0 TSval=3485486067 TSecr=3808296490
    9   0.000141 203.0.113.19 → 203.0.113.18 TCP 387 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   10   0.000143 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43196 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485486067 TSecr=3808296490
   11   0.000315 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   12   0.000368 203.0.113.19 → 203.0.113.18 TCP 66 43186 → 80 [ACK] Seq=324 Ack=239 Win=64512 Len=0 TSval=3808296490 TSecr=3485486067
   13   0.000397 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   14   0.000406 203.0.113.19 → 203.0.113.18 TCP 66 43186 → 80 [ACK] Seq=324 Ack=854 Win=64512 Len=0 TSval=3808296490 TSecr=3485486067
   15   0.010278 203.0.113.19 → 203.0.113.18 TCP 74 43212 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296500 TSecr=0 WS=1024
   16   0.010302 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43212 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486077 TSecr=3808296500 WS=1024
   17   0.010318 203.0.113.19 → 203.0.113.18 TCP 66 43212 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296500 TSecr=3485486077
   18   0.010353 203.0.113.19 → 203.0.113.18 TCP 66 43186 → 80 [FIN, ACK] Seq=324 Ack=854 Win=64512 Len=0 TSval=3808296500 TSecr=3485486067
   19   0.010371 203.0.113.19 → 203.0.113.18 TCP 387 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   20   0.010375 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43212 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485486077 TSecr=3808296500
   21   0.010397 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43186 [FIN, ACK] Seq=854 Ack=325 Win=65536 Len=0 TSval=3485486077 TSecr=3808296500
   22   0.010437 203.0.113.19 → 203.0.113.18 TCP 66 43186 → 80 [ACK] Seq=325 Ack=855 Win=64512 Len=0 TSval=3808296501 TSecr=3485486077
   23   0.020479 203.0.113.19 → 203.0.113.18 TCP 74 43216 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296511 TSecr=0 WS=1024
   24   0.020498 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43216 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486088 TSecr=3808296511 WS=1024
   25   0.020511 203.0.113.19 → 203.0.113.18 TCP 66 43216 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296511 TSecr=3485486088
   26   0.020531 203.0.113.19 → 203.0.113.18 TCP 387 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.020535 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43216 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485486088 TSecr=3808296511
   28   0.030673 203.0.113.19 → 203.0.113.18 TCP 74 43224 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296521 TSecr=0 WS=1024
   29   0.030701 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43224 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486098 TSecr=3808296521 WS=1024
   30   0.030719 203.0.113.19 → 203.0.113.18 TCP 66 43224 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296521 TSecr=3485486098
   31   0.030747 203.0.113.19 → 203.0.113.18 TCP 387 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   32   0.030753 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43224 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485486098 TSecr=3808296521
   33   0.040879 203.0.113.19 → 203.0.113.18 TCP 74 43230 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296531 TSecr=0 WS=1024
   34   0.040902 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43230 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486108 TSecr=3808296531 WS=1024
   35   0.040915 203.0.113.19 → 203.0.113.18 TCP 66 43230 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296531 TSecr=3485486108
   36   0.040940 203.0.113.19 → 203.0.113.18 TCP 387 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   37   0.040944 203.0.113.18 → 203.0.113.19 TCP 66 80 → 43230 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485486108 TSecr=3808296531
   38   0.051061 203.0.113.19 → 203.0.113.18 TCP 74 43236 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808296541 TSecr=0 WS=1024
   39   0.051079 203.0.113.18 → 203.0.113.19 TCP 74 80 → 43236 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485486118 TSecr=3808296541 WS=1024
   40   0.051090 203.0.113.19 → 203.0.113.18 TCP 66 43236 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808296541 TSecr=3485486118
… 2006 more
```

</details>

## Mechanism: HTTP DoS lab — mechanism

### In this trace

_`mechanism.md` has no `## slowhttptest.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "frame contains \"TESTING_PURPOSES_ONLY\"", "min": 1, "claim": "slowhttptest sends its fixed Referer: TESTING_PURPOSES_ONLY header"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.18", "min": 50, "claim": "many concurrent connections opened to the victim"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2046 frames (1..500000)
- PASS 'frame contains "TESTING_PURPOSES_ONLY"' matches 204 frame(s), expected 1..∞ [claim: slowhttptest sends its fixed Referer: TESTING_PURPOSES_ONLY header]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.18' matches 204 frame(s), expected 50..∞ [claim: many concurrent connections opened to the victim]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode slowhttptest"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/slowhttptest.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/slowhttptest.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools for real segmentation, incomplete requests and header bytes
- **Server/client:** victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- **Command:** `cyberlab run <lab> slowhttptest`
- **Environment:** `MODE=slowhttptest`, `PCAP=slowhttptest`, `CYBERLAB_TIMEOUT=60`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/slowhttptest.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/http_driver.py slowhttptest` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `cyberlab-g1s-http-dos-generator:latest` | `sha256:b0bf6c6fb8c5` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `88675e9e5783811f…` | **changed** |
| [`http_driver.py`](../http_driver.py) | `0fdb80beab84ba60…` | **changed** |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | **changed** |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/hulk3.py`](../generator-image/src/hulk3.py) | `982f0f91939e7d00…` | **changed** |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

> Some inputs changed after this trace was generated (a later request edited the lab). Restore the recorded versions before reproducing it byte for byte, or expect the differences those edits make.

Generator output (last 15 lines of [`slowhttptest.generator.log`](slowhttptest.generator.log)):

```text

[0mSat Dec  5 21:03:07 2026:[1;32m
slow HTTP test status on [0;32m10[1;32mth second:

[1;32minitializing:[1;32m        0
[1;32mpending:     [1;32m        0
[1;32mconnected:   [1;32m        200
[1;32merror:       [1;32m        0
[1;32mclosed:      [1;32m        0
[1;32mservice available:[1;32m   [1;32mYES[0m
[0mSat Dec  5 21:03:08 2026:[0;36m
Test ended on 11th second
Exit status:[1;36m Hit test time limit
[0m[0;36mCSV report saved to [1;36m/tmp/sht.csv
[0m[0;36mHTML report saved to [1;36m/tmp/sht.html
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> slowhttptest` with the copy as `<lab-dir>`. It regenerates `out/slowhttptest.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
