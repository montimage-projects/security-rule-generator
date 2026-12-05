# hulk.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:08:30Z; regenerate with: cyberlab doc <lab> hulk.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods) |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/) |
| Lab | `http-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:07:42Z |
| Frames | 227731 (ether, pcap) |
| Duration | 3.997662 seconds (first packet 2026-12-05 21:07:33.871523 UTC) |
| Size | 41549318 bytes |
| SHA-256 | `7949c54dc4cf14e016019802e24698f3efb202e457b150913512b9446037c577` |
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
  n0 -- "114313 frames" --> n1
  n1 -- "113418 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.19` | `f2:5f:0d:90:2f:61` | `generator` (built from `generator-image/`) | 114313 | 113418 | Docker, while the lab ran |
| Server | `203.0.113.18` | `0e:91:ea:8a:40:71` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 113418 | 114313 | Docker, while the lab ran |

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

30 of 227731 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.19
  participant p1 as Server<br/>203.0.113.18
  p0->>p1: [1] 0.000 s TCP 44372 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 44370 → 80 [SYN]
  p0->>p1: [7] 0.000 s TCP 44380 → 80 [SYN]
  p0->>p1: [8] 0.000 s TCP 44394 → 80 [SYN]
  p0->>p1: [9] 0.000 s HTTP GET /?XOTQX=YXAAVTNKK HTTP/1.1
  p0->>p1: [11] 0.000 s HTTP GET /?WCHPMS=GTXORHU HTTP/1.1
  p1-->>p0: [17] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [18] 0.000 s TCP HTTP/1.1 200 OK
  p0->>p1: [21] 0.000 s HTTP GET /?XJGFXLON=PSXTCGQ HTTP/1.1
  p1-->>p0: [22] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [23] 0.000 s HTTP GET /?ZFU=ZHOGFS HTTP/1.1
  p1-->>p0: [26] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [33] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [34] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [37] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [39] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [43] 0.001 s TCP 44408 → 80 [SYN]
  p0->>p1: [52] 0.001 s TCP 44410 → 80 [SYN]
  p0->>p1: [54] 0.001 s TCP 44418 → 80 [SYN]
  p0->>p1: [56] 0.001 s HTTP GET /?KZHHLDEAV=KIFWE HTTP/1.1
  p1-->>p0: [60] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [62] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [64] 0.002 s HTTP GET /?CNYQPDLL=NYT HTTP/1.1
  p0->>p1: [66] 0.002 s HTTP GET /?VYGCAFMQJO=VLOQK HTTP/1.1
  p0->>p1: [68] 0.002 s TCP 44424 → 80 [SYN]
  p1-->>p0: [72] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [74] 0.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [79] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [81] 0.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [84] 0.002 s TCP 44428 → 80 [SYN]
  Note over p0,p1: 227701 more frame(s) not drawn, 151899 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8"]
  y-axis "frames"
  bar [10646, 10905, 11162, 11443, 12174, 11505, 11350, 11258, 10872, 11095, 11034, 11079, 11726, 11700, 11219, 11976, 12112, 11112, 11290, 12073]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 189815
  "HTTP" : 37916
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:227731 bytes:37905598
  ip                                     frames:227731 bytes:37905598
    tcp                                  frames:227731 bytes:37905598
      http                               frames:37916 bytes:20657266
        data-text-lines                  frames:18958 bytes:12910398
          tcp.segments                   frames:18958 bytes:12910398
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.19         <-> 203.0.113.18          113418 23 MB      114313 14 MB      227731 37 MB         0.000000000         3.9977
```

Packets (first 40 of 227731) (`tshark -n -r hulk.pcap`):

```text
    1   0.000000 203.0.113.19 → 203.0.113.18 TCP 74 44372 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808573345 TSecr=0 WS=1024
    2   0.000020 203.0.113.18 → 203.0.113.19 TCP 74 80 → 44372 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485762923 TSecr=3808573345 WS=1024
    3   0.000022 203.0.113.19 → 203.0.113.18 TCP 74 44370 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808573345 TSecr=0 WS=1024
    4   0.000024 203.0.113.18 → 203.0.113.19 TCP 74 80 → 44370 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485762923 TSecr=3808573345 WS=1024
    5   0.000039 203.0.113.19 → 203.0.113.18 TCP 66 44370 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
    6   0.000053 203.0.113.19 → 203.0.113.18 TCP 66 44372 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
    7   0.000085 203.0.113.19 → 203.0.113.18 TCP 74 44380 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808573346 TSecr=0 WS=1024
    8   0.000085 203.0.113.19 → 203.0.113.18 TCP 74 44394 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808573346 TSecr=0 WS=1024
    9   0.000104 203.0.113.19 → 203.0.113.18 HTTP 389 GET /?XOTQX=YXAAVTNKK HTTP/1.1 
   10   0.000108 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44372 [ACK] Seq=1 Ack=324 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   11   0.000111 203.0.113.19 → 203.0.113.18 HTTP 434 GET /?WCHPMS=GTXORHU HTTP/1.1 
   12   0.000112 203.0.113.18 → 203.0.113.19 TCP 74 80 → 44380 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485762923 TSecr=3808573346 WS=1024
   13   0.000112 203.0.113.18 → 203.0.113.19 TCP 74 80 → 44394 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485762923 TSecr=3808573346 WS=1024
   14   0.000125 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44370 [ACK] Seq=1 Ack=369 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   15   0.000132 203.0.113.19 → 203.0.113.18 TCP 66 44394 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   16   0.000132 203.0.113.19 → 203.0.113.18 TCP 66 44380 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   17   0.000205 203.0.113.18 → 203.0.113.19 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   18   0.000205 203.0.113.18 → 203.0.113.19 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.000221 203.0.113.19 → 203.0.113.18 TCP 66 44370 → 80 [ACK] Seq=369 Ack=234 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   20   0.000222 203.0.113.19 → 203.0.113.18 TCP 66 44372 → 80 [ACK] Seq=324 Ack=234 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   21   0.000232 203.0.113.19 → 203.0.113.18 HTTP 440 GET /?XJGFXLON=PSXTCGQ HTTP/1.1 
   22   0.000233 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   23   0.000235 203.0.113.19 → 203.0.113.18 HTTP 408 GET /?ZFU=ZHOGFS HTTP/1.1 
   24   0.000238 203.0.113.19 → 203.0.113.18 TCP 66 44370 → 80 [ACK] Seq=369 Ack=849 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   25   0.000243 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44394 [ACK] Seq=1 Ack=375 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   26   0.000246 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   27   0.000248 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44380 [ACK] Seq=1 Ack=343 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   28   0.000250 203.0.113.19 → 203.0.113.18 TCP 66 44372 → 80 [ACK] Seq=324 Ack=849 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   29   0.000257 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44370 [FIN, ACK] Seq=849 Ack=369 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   30   0.000262 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44372 [FIN, ACK] Seq=849 Ack=324 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   31   0.000338 203.0.113.19 → 203.0.113.18 TCP 66 44372 → 80 [FIN, ACK] Seq=324 Ack=850 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   32   0.000343 203.0.113.18 → 203.0.113.19 TCP 66 80 → 44372 [ACK] Seq=850 Ack=325 Win=65536 Len=0 TSval=3485762923 TSecr=3808573346
   33   0.000361 203.0.113.18 → 203.0.113.19 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   34   0.000384 203.0.113.18 → 203.0.113.19 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   35   0.000396 203.0.113.19 → 203.0.113.18 TCP 66 44394 → 80 [ACK] Seq=375 Ack=234 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   36   0.000423 203.0.113.19 → 203.0.113.18 TCP 66 44380 → 80 [ACK] Seq=343 Ack=234 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   37   0.000427 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   38   0.000437 203.0.113.19 → 203.0.113.18 TCP 66 44394 → 80 [ACK] Seq=375 Ack=849 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
   39   0.000462 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   40   0.000474 203.0.113.19 → 203.0.113.18 TCP 66 44380 → 80 [ACK] Seq=343 Ack=849 Win=64512 Len=0 TSval=3808573346 TSecr=3485762923
… 227691 more
```

</details>

## Mechanism: HTTP DoS lab — mechanism

### In this trace

_`mechanism.md` has no `## hulk.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "http.request && ip.dst==203.0.113.18", "min": 20, "claim": "HULK HTTP request flood (>=20 requests)"},
  {"filter": "frame contains \"ISO-8859-1,utf-8;q=0.7,*;q=0.7\"", "min": 1, "claim": "HULK sends its fixed Accept-Charset header"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 227731 frames (1..500000)
- PASS 'http.request && ip.dst==203.0.113.18' matches 18958 frame(s), expected 20..∞ [claim: HULK HTTP request flood (>=20 requests)]
- PASS 'frame contains "ISO-8859-1,utf-8;q=0.7,*;q=0.7"' matches 18958 frame(s), expected 1..∞ [claim: HULK sends its fixed Accept-Charset header]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode hulk"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/hulk.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/hulk.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools for real segmentation, incomplete requests and header bytes
- **Server/client:** victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- **Command:** `cyberlab run <lab> hulk`
- **Environment:** `MODE=hulk`, `PCAP=hulk`, `CYBERLAB_TIMEOUT=60`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 262144 --immediate-mode -U -w /cap/hulk.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/http_driver.py hulk` |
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

Generator output (last 2 lines of [`hulk.generator.log`](hulk.generator.log)):

```text
+ python3 /opt/tools/hulk3.py http://203.0.113.18/ || true
hulk done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> hulk` with the copy as `<lab-dir>`. It regenerates `out/hulk.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
