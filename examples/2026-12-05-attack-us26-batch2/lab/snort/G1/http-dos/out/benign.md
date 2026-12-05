# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:08:30Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of HTTP(S) DoS tools against an nginx victim (slow and application-exhaustion floods) |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/) |
| Lab | `http-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:04:42Z |
| Frames | 60 (ether, pcap) |
| Duration | 0.024289 seconds (first packet 2026-12-05 21:04:38.788805 UTC) |
| Size | 9869 bytes |
| SHA-256 | `f4d1742843657e213f342c66efea0d82ad37d45abbf8cc7e07fbdf9ae19d928d` |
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
  n0 -- "35 frames" --> n1
  n1 -- "25 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.19` | `de:ac:8e:a7:78:43` | `generator` (built from `generator-image/`) | 35 | 25 | Docker, while the lab ran |
| Server | `203.0.113.18` | `fa:0d:24:1b:ed:64` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 25 | 35 | Docker, while the lab ran |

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

20 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.19
  participant p1 as Server<br/>203.0.113.18
  p0->>p1: [1] 0.000 s TCP 58380 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.006 s TCP 58390 → 80 [SYN]
  p0->>p1: [16] 0.006 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.006 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 0.011 s TCP 58394 → 80 [SYN]
  p0->>p1: [28] 0.011 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 0.016 s TCP 58408 → 80 [SYN]
  p0->>p1: [40] 0.016 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 0.017 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 0.017 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 0.024 s TCP 58418 → 80 [SYN]
  p0->>p1: [52] 0.024 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 0.024 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 0.024 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 40 more frame(s) not drawn, 40 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022", "0.023", "0.024"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 5, 7]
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
eth                                      frames:60 bytes:8885
  ip                                     frames:60 bytes:8885
    tcp                                  frames:60 bytes:8885
      http                               frames:10 bytes:4315
        data-text-lines                  frames:5 bytes:3405
          tcp.segments                   frames:5 bytes:3405
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.19         <-> 203.0.113.18              25 5955 bytes      35 2930 bytes      60 8885 bytes     0.000000000         0.0243
```

Packets (first 40 of 60) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 203.0.113.19 → 203.0.113.18 TCP 74 58380 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808398263 TSecr=0 WS=1024
    2   0.000029 203.0.113.18 → 203.0.113.19 TCP 74 80 → 58380 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485587840 TSecr=3808398263 WS=1024
    3   0.000050 203.0.113.19 → 203.0.113.18 TCP 66 58380 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808398263 TSecr=3485587840
    4   0.000108 203.0.113.19 → 203.0.113.18 HTTP 182 GET / HTTP/1.1 
    5   0.000119 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58380 [ACK] Seq=1 Ack=117 Win=65536 Len=0 TSval=3485587840 TSecr=3808398263
    6   0.000237 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000254 203.0.113.19 → 203.0.113.18 TCP 66 58380 → 80 [ACK] Seq=117 Ack=239 Win=64512 Len=0 TSval=3808398263 TSecr=3485587840
    8   0.000267 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000272 203.0.113.19 → 203.0.113.18 TCP 66 58380 → 80 [ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398263 TSecr=3485587840
   10   0.000359 203.0.113.19 → 203.0.113.18 TCP 66 58380 → 80 [FIN, ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398263 TSecr=3485587840
   11   0.000437 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58380 [FIN, ACK] Seq=854 Ack=118 Win=65536 Len=0 TSval=3485587840 TSecr=3808398263
   12   0.000491 203.0.113.19 → 203.0.113.18 TCP 66 58380 → 80 [ACK] Seq=118 Ack=855 Win=64512 Len=0 TSval=3808398263 TSecr=3485587840
   13   0.006232 203.0.113.19 → 203.0.113.18 TCP 74 58390 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808398269 TSecr=0 WS=1024
   14   0.006248 203.0.113.18 → 203.0.113.19 TCP 74 80 → 58390 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485587846 TSecr=3808398269 WS=1024
   15   0.006258 203.0.113.19 → 203.0.113.18 TCP 66 58390 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808398269 TSecr=3485587846
   16   0.006282 203.0.113.19 → 203.0.113.18 HTTP 182 GET / HTTP/1.1 
   17   0.006284 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58390 [ACK] Seq=1 Ack=117 Win=65536 Len=0 TSval=3485587846 TSecr=3808398269
   18   0.006453 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.006482 203.0.113.19 → 203.0.113.18 TCP 66 58390 → 80 [ACK] Seq=117 Ack=239 Win=64512 Len=0 TSval=3808398269 TSecr=3485587846
   20   0.006508 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   0.006519 203.0.113.19 → 203.0.113.18 TCP 66 58390 → 80 [ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398269 TSecr=3485587846
   22   0.006617 203.0.113.19 → 203.0.113.18 TCP 66 58390 → 80 [FIN, ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398269 TSecr=3485587846
   23   0.006650 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58390 [FIN, ACK] Seq=854 Ack=118 Win=65536 Len=0 TSval=3485587846 TSecr=3808398269
   24   0.006673 203.0.113.19 → 203.0.113.18 TCP 66 58390 → 80 [ACK] Seq=118 Ack=855 Win=64512 Len=0 TSval=3808398269 TSecr=3485587846
   25   0.011356 203.0.113.19 → 203.0.113.18 TCP 74 58394 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808398274 TSecr=0 WS=1024
   26   0.011373 203.0.113.18 → 203.0.113.19 TCP 74 80 → 58394 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485587851 TSecr=3808398274 WS=1024
   27   0.011382 203.0.113.19 → 203.0.113.18 TCP 66 58394 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808398274 TSecr=3485587851
   28   0.011408 203.0.113.19 → 203.0.113.18 HTTP 182 GET / HTTP/1.1 
   29   0.011411 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58394 [ACK] Seq=1 Ack=117 Win=65536 Len=0 TSval=3485587851 TSecr=3808398274
   30   0.011587 203.0.113.18 → 203.0.113.19 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   0.011621 203.0.113.19 → 203.0.113.18 TCP 66 58394 → 80 [ACK] Seq=117 Ack=239 Win=64512 Len=0 TSval=3808398274 TSecr=3485587851
   32   0.011643 203.0.113.18 → 203.0.113.19 HTTP 681 HTTP/1.1 200 OK  (text/html)
   33   0.011656 203.0.113.19 → 203.0.113.18 TCP 66 58394 → 80 [ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398274 TSecr=3485587851
   34   0.011757 203.0.113.19 → 203.0.113.18 TCP 66 58394 → 80 [FIN, ACK] Seq=117 Ack=854 Win=64512 Len=0 TSval=3808398275 TSecr=3485587851
   35   0.011801 203.0.113.18 → 203.0.113.19 TCP 66 80 → 58394 [FIN, ACK] Seq=854 Ack=118 Win=65536 Len=0 TSval=3485587852 TSecr=3808398275
   36   0.011834 203.0.113.19 → 203.0.113.18 TCP 66 58394 → 80 [ACK] Seq=118 Ack=855 Win=64512 Len=0 TSval=3808398275 TSecr=3485587852
   37   0.016415 203.0.113.19 → 203.0.113.18 TCP 74 58408 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3808398279 TSecr=0 WS=1024
   38   0.016429 203.0.113.18 → 203.0.113.19 TCP 74 80 → 58408 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3485587856 TSecr=3808398279 WS=1024
   39   0.016438 203.0.113.19 → 203.0.113.18 TCP 66 58408 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3808398279 TSecr=3485587856
   40   0.016463 203.0.113.19 → 203.0.113.18 HTTP 182 GET / HTTP/1.1
… 20 more
```

</details>

## Mechanism: HTTP DoS lab — mechanism

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "http.request && ip.dst==203.0.113.18", "min": 1, "claim": "ordinary browser GETs"},
  {"filter": "frame contains \"TESTING_PURPOSES_ONLY\"", "max": 0, "claim": "no slowhttptest marker in benign"},
  {"filter": "frame contains \"MSOffice 12\"", "max": 0, "claim": "no slowloris marker in benign"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..500000)
- PASS 'http.request && ip.dst==203.0.113.18' matches 5 frame(s), expected 1..∞ [claim: ordinary browser GETs]
- PASS 'frame contains "TESTING_PURPOSES_ONLY"' matches 0 frame(s), expected 0..0 [claim: no slowhttptest marker in benign]
- PASS 'frame contains "MSOffice 12"' matches 0 frame(s), expected 0..0 [claim: no slowloris marker in benign]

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

- **Generator:** lab — real tools for real segmentation, incomplete requests and header bytes
- **Server/client:** victim nginx:1.27-alpine; generator Debian 12 (slowhttptest, perl/slowloris.pl, python3/GoldenEye, HULK py3 port)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=60`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/http_driver.py benign` |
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

Generator output (last 5 lines of [`benign.generator.log`](benign.generator.log)):

```text
+ curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0' -H 'Accept: text/html' http://203.0.113.18/ >/dev/null || true
+ curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0' -H 'Accept: text/html' http://203.0.113.18/ >/dev/null || true
+ curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0' -H 'Accept: text/html' http://203.0.113.18/ >/dev/null || true
+ curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0' -H 'Accept: text/html' http://203.0.113.18/ >/dev/null || true
+ curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0' -H 'Accept: text/html' http://203.0.113.18/ >/dev/null || true
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
