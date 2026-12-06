# goldeneye.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:08:30Z; regenerate with: cyberlab doc <lab> goldeneye.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods) |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/) |
| Lab | `http-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:07:08Z |
| Frames | 337349 (ether, pcap) |
| Duration | 9.951700 seconds (first packet 2026-12-05 21:06:54.033707 UTC) |
| Size | 63913062 bytes |
| SHA-256 | `353ecfd7f1fc722f0477d3b88af3ce9156f7561c127c9bde7147c0ebae807b7d` |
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
  n0 -- "196905 frames" --> n1
  n1 -- "140444 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.19` | `0e:5c:37:dd:67:05` | `generator` (built from `generator-image/`) | 196905 | 140444 | Docker, while the lab ran |
| Server | `203.0.113.18` | `da:b6:98:a7:1c:9c` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 140444 | 196905 | Docker, while the lab ran |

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

30 of 337349 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.19
  participant p1 as Server<br/>203.0.113.18
  p0->>p1: [1] 0.000 s TCP 52520 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /?qJ6dUbSSw=n7PIk#amp;6wcYC5oB5=1KdU2XCH#amp;ip2M=mem5od…
  p0->>p1: [6] 0.000 s TCP 52524 → 80 [SYN]
  p0->>p1: [9] 0.000 s HTTP GET /?tuO8fT6=FyN#amp;HmxAVTL8=NPswj#amp;Q2cRr2q5Ox=0kt8mkqS…
  p1-->>p0: [10] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [13] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [15] 0.000 s TCP 52538 → 80 [SYN]
  p0->>p1: [18] 0.000 s HTTP GET /?Daw=PNN6MtX0exDu#amp;ndaRoCSuac=uKKWlsIs7CKEiP7P0…
  p0->>p1: [20] 0.000 s TCP 52550 → 80 [SYN]
  p0->>p1: [23] 0.000 s HTTP GET /?CxbWWCq=yQOwGh5#amp;EFlP=bSQvOuqJX#amp;6th2=Hkvat#amp;8A0…
  p1-->>p0: [25] 0.000 s TCP HTTP/1.1 200 OK
  p0->>p1: [27] 0.000 s TCP 52562 → 80 [SYN]
  p1-->>p0: [30] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.000 s HTTP GET /?3PP=fXww6#amp;0ytebs6ug=yakXk HTTP/1.1
  p1-->>p0: [34] 0.000 s TCP HTTP/1.1 200 OK
  p0->>p1: [35] 0.001 s TCP 52564 → 80 [SYN]
  p0->>p1: [39] 0.001 s HTTP GET /?gEqpjTr=tG8bArXMvWaa7eV#amp;jWKDYyd=HY8f4iKE5H3X#amp;…
  p1-->>p0: [41] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [42] 0.001 s TCP HTTP/1.1 200 OK
  p0->>p1: [45] 0.001 s TCP 52572 → 80 [SYN]
  p1-->>p0: [47] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [50] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [52] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [53] 0.001 s HTTP GET /?kWe3OOQh=xPE0HG HTTP/1.1
  p1-->>p0: [56] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [58] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [60] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [62] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [64] 0.001 s TCP 52584 → 80 [SYN]
  p0->>p1: [67] 0.001 s HTTP GET /?4c5w1YWL1=fOLdWm#amp;yNgB41Ss4=1Nm88#amp;QMQd0F=UMI#amp;5…
  Note over p0,p1: 337319 more frame(s) not drawn, 223714 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5"]
  y-axis "frames"
  bar [76290, 77699, 23313, 11325, 10598, 11030, 11780, 9897, 16218, 11159, 9616, 10815, 11702, 12232, 9540, 11787, 11484, 153, 0, 711]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 280887
  "HTTP" : 56462
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:337349 bytes:58515454
  ip                                     frames:337349 bytes:58515454
    tcp                                  frames:337349 bytes:58515454
      http                               frames:56462 bytes:32806238
        data-text-lines                  frames:28231 bytes:19225311
          tcp.segments                   frames:28231 bytes:19225311
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.19         <-> 203.0.113.18          140444 33 MB      196905 24 MB      337349 58 MB         0.000000000         9.9517
```

Packets (first 40 of 337349) (`tshark -n -r goldeneye.pcap`):

```text
    1   0.000000 203.0.113.19 → 203.0.113.18 TCP 74 52520 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
    2   0.000019 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52520 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
    3   0.000032 203.0.113.19 → 203.0.113.18 TCP 66 52520 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
    4   0.000071 203.0.113.19 → 203.0.113.18 HTTP 408 GET /?qJ6dUbSSw=n7PIk&6wcYC5oB5=1KdU2XCH&ip2M=mem5odqVtVR6 HTTP/1.1 
    5   0.000076 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52520 [ACK] Seq=1 Ack=343 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
    6   0.000187 203.0.113.19 → 203.0.113.18 TCP 74 52524 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
    7   0.000192 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52524 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
    8   0.000196 203.0.113.19 → 203.0.113.18 TCP 66 52524 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
    9   0.000205 203.0.113.19 → 203.0.113.18 HTTP 537 GET /?tuO8fT6=FyN&HmxAVTL8=NPswj&Q2cRr2q5Ox=0kt8mkqSYOJl8 HTTP/1.1 
   10   0.000204 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   11   0.000207 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52524 [ACK] Seq=1 Ack=472 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
   12   0.000222 203.0.113.19 → 203.0.113.18 TCP 66 52520 → 80 [ACK] Seq=343 Ack=239 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   13   0.000242 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   14   0.000247 203.0.113.19 → 203.0.113.18 TCP 66 52520 → 80 [ACK] Seq=343 Ack=854 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   15   0.000271 203.0.113.19 → 203.0.113.18 TCP 74 52538 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
   16   0.000275 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52538 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
   17   0.000279 203.0.113.19 → 203.0.113.18 TCP 66 52538 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   18   0.000287 203.0.113.19 → 203.0.113.18 HTTP 387 GET /?Daw=PNN6MtX0exDu&ndaRoCSuac=uKKWlsIs7CKEiP7P0EA&iValqIi=EijNgPG610I HTTP/1.1 
   19   0.000288 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52538 [ACK] Seq=1 Ack=322 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
   20   0.000356 203.0.113.19 → 203.0.113.18 TCP 74 52550 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
   21   0.000360 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52550 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
   22   0.000364 203.0.113.19 → 203.0.113.18 TCP 66 52550 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   23   0.000374 203.0.113.19 → 203.0.113.18 HTTP 431 GET /?CxbWWCq=yQOwGh5&EFlP=bSQvOuqJX&6th2=Hkvat&8A0vRcSP=Y3aahw74TmbWXvdq HTTP/1.1 
   24   0.000375 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52550 [ACK] Seq=1 Ack=366 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
   25   0.000380 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   26   0.000408 203.0.113.19 → 203.0.113.18 TCP 66 52524 → 80 [ACK] Seq=472 Ack=239 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   27   0.000425 203.0.113.19 → 203.0.113.18 TCP 74 52562 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
   28   0.000428 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52562 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
   29   0.000432 203.0.113.19 → 203.0.113.18 TCP 66 52562 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   30   0.000433 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   31   0.000440 203.0.113.19 → 203.0.113.18 HTTP 463 GET /?3PP=fXww6&0ytebs6ug=yakXk HTTP/1.1 
   32   0.000442 203.0.113.19 → 203.0.113.18 TCP 66 52524 → 80 [ACK] Seq=472 Ack=854 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   33   0.000441 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52562 [ACK] Seq=1 Ack=398 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
   34   0.000478 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   35   0.000503 203.0.113.19 → 203.0.113.18 TCP 74 52564 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808533508 TSecr=0 WS=1024
   36   0.000506 203.0.113.18 → 203.0.113.19 TCP 74 80 → 52564 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485723085 TSecr=3808533508 WS=1024
   37   0.000511 203.0.113.19 → 203.0.113.18 TCP 66 52564 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   38   0.000512 203.0.113.19 → 203.0.113.18 TCP 66 52538 → 80 [ACK] Seq=322 Ack=239 Win=64512 Len=0 TSval=3808533508 TSecr=3485723085
   39   0.000518 203.0.113.19 → 203.0.113.18 HTTP 525 GET /?gEqpjTr=tG8bArXMvWaa7eV&jWKDYyd=HY8f4iKE5H3X&hJa=m11GPSqTwB&TBaMHeCwRa=F8QUY8gXH4SX&7cRhC=biDqmfTafk HTTP/1.1 
   40   0.000519 203.0.113.18 → 203.0.113.19 TCP 66 80 → 52564 [ACK] Seq=1 Ack=460 Win=65536 Len=0 TSval=3485723085 TSecr=3808533508
… 337309 more
```

</details>

## Mechanism: HTTP DoS lab — mechanism

### In this trace

_`mechanism.md` has no `## goldeneye.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "http.request && ip.dst==203.0.113.18", "min": 20, "claim": "GoldenEye HTTP request flood (>=20 requests)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 337349 frames (1..500000)
- PASS 'http.request && ip.dst==203.0.113.18' matches 28231 frame(s), expected 20..∞ [claim: GoldenEye HTTP request flood (>=20 requests)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode goldeneye"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/goldeneye.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 3 checks, PASS"]
  s6["out/goldeneye.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools for real segmentation, incomplete requests and header bytes
- **Server/client:** victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- **Command:** `cyberlab run <lab> goldeneye`
- **Environment:** `MODE=goldeneye`, `PCAP=goldeneye`, `CYBERLAB_TIMEOUT=60`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 262144 --immediate-mode -U -w /cap/goldeneye.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/http_driver.py goldeneye` |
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

Generator output (last 5 lines of [`goldeneye.generator.log`](goldeneye.generator.log)):

```text
+ timeout 10 python3 /opt/tools/goldeneye.py http://203.0.113.18/ -w 3 -s 10 -m get || true

GoldenEye v2.1 by Jan Seidl <jseidl@wroot.org>

Hitting webserver in mode 'get' with 3 workers running 10 connections each. Hit CTRL+C to cancel.
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> goldeneye` with the copy as `<lab-dir>`. It regenerates `out/goldeneye.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
