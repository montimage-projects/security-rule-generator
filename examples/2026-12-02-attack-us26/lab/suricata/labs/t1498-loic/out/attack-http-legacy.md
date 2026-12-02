# attack-http-legacy.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:26:44Z; regenerate with: cyberlab doc <lab> attack-http-legacy.pcap -->

About 300 GET /<random> with only Host and the MSIE 6 User-Agent; rule 1092040 fires.

| | |
|---|---|
| Mission | Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `t1498-loic` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:26:41Z |
| Frames | 2400 (ether, pcap) |
| Duration | 0.089204 seconds (first packet 2026-12-02 20:26:34.064431 UTC) |
| Size | 281424 bytes |
| SHA-256 | `f6697bf6876fa9bd928353ea0ab1838a76cc4b4e3397c321dd42999beac1a55d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "1500 frames" --> n1
  n1 -- "900 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `26:ad:d0:e9:e9:e2` | `generator` (`python:3.12-slim`) | 1500 | 900 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `86:bf:af:60:d0:a5` | `victim` (`nginx:1.27-alpine`) | 900 | 1500 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood and |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding (mapped to T1498.001 in the CAPEC STIX bundle, pages fetched 2026-12-02) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source, NewEraCracker/LOIC master: src/HTTPFlooder.cs, src/Functions.cs (RandomHttpHeader, RandomUserAgent, RandomString), src/XXPFlooder.cs, src/frmMain.cs (default message "U dun goofed"); first commit a4aa2b5 for the legacy request → loic.py sends the same bytes with the same socket pattern (new connection per HTTP request; persistent connection with repeated sends for TCP); departure: Python threads instead of the .NET BackgroundWorker, 10 threads, bounded counts

## What it contains

- **Protocol:** HTTP over TCP 80; raw TCP payload to port 80 for the TCP mode
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** LOIC direct network floods (HTTP and TCP modes) against an nginx web server, for Suricata flood rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack-http.pcap, attack-http-legacy.pcap, attack-tcp.pcap, attack-tcp-random.pcap, benign.pcap

### Exchange

30 of 2400 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 39392 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 39404 → 80 [SYN]
  p0->>p1: [7] 0.001 s TCP 39410 → 80 [SYN]
  p0->>p1: [10] 0.001 s TCP 39418 → 80 [SYN]
  p0->>p1: [13] 0.001 s HTTP GET /UNTQET HTTP/1.1
  p0->>p1: [15] 0.001 s HTTP GET /CWRBMH HTTP/1.1
  p1-->>p0: [17] 0.001 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [19] 0.001 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.001 s TCP 39404 → 80 [RST, ACK]
  p0->>p1: [22] 0.001 s TCP 39410 → 80 [RST, ACK]
  p0->>p1: [23] 0.001 s HTTP GET /TOMHHL HTTP/1.1
  p0->>p1: [25] 0.001 s HTTP GET /DQJOIM HTTP/1.1
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [28] 0.001 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.001 s TCP 39392 → 80 [RST, ACK]
  p0->>p1: [32] 0.001 s TCP 39418 → 80 [RST, ACK]
  p0->>p1: [33] 0.002 s TCP 39430 → 80 [SYN]
  p0->>p1: [36] 0.003 s HTTP GET /POGRLP HTTP/1.1
  p1-->>p0: [38] 0.003 s HTTP HTTP/1.1 200 OK
  p0->>p1: [39] 0.003 s TCP 39438 → 80 [SYN]
  p0->>p1: [41] 0.003 s TCP 39454 → 80 [SYN]
  p0->>p1: [46] 0.003 s TCP 39460 → 80 [SYN]
  p0->>p1: [49] 0.003 s TCP 39430 → 80 [RST, ACK]
  p0->>p1: [50] 0.003 s HTTP GET /DLHJTW HTTP/1.1
  p1-->>p0: [52] 0.003 s HTTP HTTP/1.1 200 OK
  p0->>p1: [54] 0.003 s HTTP GET /ZQQUTN HTTP/1.1
  p0->>p1: [56] 0.003 s HTTP GET /DCWLZR HTTP/1.1
  p1-->>p0: [58] 0.003 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [60] 0.003 s HTTP HTTP/1.1 200 OK
  p0->>p1: [62] 0.004 s TCP 39474 → 80 [SYN]
  Note over p0,p1: 2370 more frame(s) not drawn, 1200 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085"]
  y-axis "frames"
  bar [104, 194, 131, 31, 107, 123, 138, 177, 156, 149, 137, 157, 149, 159, 160, 122, 117, 89]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 1800
  "HTTP" : 600
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2400 bytes:243000
  ip                                     frames:2400 bytes:243000
    tcp                                  frames:2400 bytes:243000
      http                               frames:600 bytes:119400
        data                             frames:300 bytes:69000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               900 111 kB       1500 132 kB       2400 243 kB        0.000000000         0.0892
```

Packets (first 40 of 2400) (`tshark -n -r attack-http-legacy.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 39392 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239462 TSecr=0 WS=128
    2   0.000031   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39392 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076576102 TSecr=2760239462 WS=128
    3   0.000058   172.22.0.2 → 172.22.0.1   TCP 66 39392 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760239463 TSecr=4076576102
    4   0.000339   172.22.0.2 → 172.22.0.1   TCP 74 39404 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239463 TSecr=0 WS=128
    5   0.000367   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39404 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076576102 TSecr=2760239463 WS=128
    6   0.000385   172.22.0.2 → 172.22.0.1   TCP 66 39404 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760239463 TSecr=4076576102
    7   0.000540   172.22.0.2 → 172.22.0.1   TCP 74 39410 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239463 TSecr=0 WS=128
    8   0.000554   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39410 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076576102 TSecr=2760239463 WS=128
    9   0.000565   172.22.0.2 → 172.22.0.1   TCP 66 39410 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760239463 TSecr=4076576102
   10   0.000579   172.22.0.2 → 172.22.0.1   TCP 74 39418 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239463 TSecr=0 WS=128
   11   0.000594   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39418 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076576102 TSecr=2760239463 WS=128
   12   0.000615   172.22.0.2 → 172.22.0.1   TCP 66 39418 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760239463 TSecr=4076576102
   13   0.000675   172.22.0.2 → 172.22.0.1   HTTP 168 GET /UNTQET HTTP/1.1 
   14   0.000682   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39410 [ACK] Seq=1 Ack=103 Win=65152 Len=0 TSval=4076576102 TSecr=2760239463
   15   0.000726   172.22.0.2 → 172.22.0.1   HTTP 168 GET /CWRBMH HTTP/1.1 
   16   0.000733   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39404 [ACK] Seq=1 Ack=103 Win=65152 Len=0 TSval=4076576102 TSecr=2760239463
   17   0.000787   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   18   0.000802   172.22.0.2 → 172.22.0.1   TCP 66 39410 → 80 [ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239463 TSecr=4076576102
   19   0.000817   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   20   0.000825   172.22.0.2 → 172.22.0.1   TCP 66 39404 → 80 [ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239463 TSecr=4076576102
   21   0.000869   172.22.0.2 → 172.22.0.1   TCP 66 39404 → 80 [RST, ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239463 TSecr=4076576102
   22   0.000918   172.22.0.2 → 172.22.0.1   TCP 66 39410 → 80 [RST, ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239463 TSecr=4076576102
   23   0.001048   172.22.0.2 → 172.22.0.1   HTTP 168 GET /TOMHHL HTTP/1.1 
   24   0.001058   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39392 [ACK] Seq=1 Ack=103 Win=65152 Len=0 TSval=4076576103 TSecr=2760239464
   25   0.001103   172.22.0.2 → 172.22.0.1   HTTP 168 GET /DQJOIM HTTP/1.1 
   26   0.001115   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39418 [ACK] Seq=1 Ack=103 Win=65152 Len=0 TSval=4076576103 TSecr=2760239464
   27   0.001188   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   28   0.001195   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   29   0.001199   172.22.0.2 → 172.22.0.1   TCP 66 39418 → 80 [ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239464 TSecr=4076576103
   30   0.001208   172.22.0.2 → 172.22.0.1   TCP 66 39392 → 80 [ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239464 TSecr=4076576103
   31   0.001247   172.22.0.2 → 172.22.0.1   TCP 66 39392 → 80 [RST, ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239464 TSecr=4076576103
   32   0.001370   172.22.0.2 → 172.22.0.1   TCP 66 39418 → 80 [RST, ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239464 TSecr=4076576103
   33   0.002459   172.22.0.2 → 172.22.0.1   TCP 74 39430 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239465 TSecr=0 WS=128
   34   0.002484   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39430 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076576104 TSecr=2760239465 WS=128
   35   0.002503   172.22.0.2 → 172.22.0.1   TCP 66 39430 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760239465 TSecr=4076576104
   36   0.002563   172.22.0.2 → 172.22.0.1   HTTP 168 GET /POGRLP HTTP/1.1 
   37   0.002568   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39430 [ACK] Seq=1 Ack=103 Win=65152 Len=0 TSval=4076576104 TSecr=2760239465
   38   0.002777   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   39   0.002787   172.22.0.2 → 172.22.0.1   TCP 74 39438 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760239465 TSecr=0 WS=128
   40   0.002793   172.22.0.2 → 172.22.0.1   TCP 66 39430 → 80 [ACK] Seq=103 Ack=165 Win=64128 Len=0 TSval=2760239465 TSecr=4076576104
… 2360 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the LOIC attacker (one host, 10 threads)
- victim: nginx web server on port 80

LOIC floods a server from the attacker's host. In HTTP mode each thread opens a TCP connection, sends one short GET with a minimal header set, reads part of the reply, closes, and starts again. In TCP mode each thread opens a connection and sends a fixed message ("U dun goofed" by default) again and again with Nagle off, so every send is its own small segment, until the server closes the connection; then it reconnects.

```mermaid
sequenceDiagram
  participant G as generator (LOIC)
  participant V as victim (nginx)
  loop HTTP mode, per request
    G->>V: SYN / handshake
    G->>V: GET / (Host, User-Agent, Accept)
    V-->>G: 200 ok
  end
  loop TCP mode, per connection
    G->>V: "U dun goofed" (x hundreds, small segments)
    V-->>G: 400 / close
  end
```

### In this trace

300 requests, legacy LOIC header format (MSIE 6 User-Agent, random path).

```mermaid
flowchart LR
  L[LOIC legacy] -->|300 x new conn + GET /RANDOM| V[victim]
```

### References

- T1498.001 Direct Network Flood: https://attack.mitre.org/techniques/T1498/001/
- CAPEC-482 TCP Flood: https://capec.mitre.org/data/definitions/482.html
- CAPEC-125 Flooding: https://capec.mitre.org/data/definitions/125.html
- LOIC source: https://github.com/NewEraCracker/LOIC (src/HTTPFlooder.cs, src/XXPFlooder.cs, src/Functions.cs, src/frmMain.cs)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent == \"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)\"", "min": 280, "claim": "legacy fixed MSIE 6 User-Agent"},
  {"filter": "http.request && !http.accept", "min": 280, "claim": "legacy header set: Host, User-Agent only"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 280}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2400 frames (1..10000)
- PASS 'http.user_agent == "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.0)"' matches 300 frame(s), expected 280..∞ [claim: legacy fixed MSIE 6 User-Agent]
- PASS 'http.request && !http.accept' matches 300 frame(s), expected 280..∞ [claim: legacy header set: Host, User-Agent only]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 300 frame(s), expected 280..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-http-legacy"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-http-legacy.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-http-legacy.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- **Server/client:** victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- **Command:** `cyberlab run <lab> attack-http-legacy`
- **Environment:** `MODE=attack-http-legacy`, `PCAP=attack-http-legacy`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack-http-legacy.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic.py victim attack-http-legacy` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `da7766d4740e4209…` | same |
| [`loic.py`](../loic.py) | `d319e421c2cc9f26…` | same |
| [`nginx.conf`](../nginx.conf) | `835a2dab86d83ee2…` | same |

Generator output (last 1 lines of [`attack-http-legacy.generator.log`](attack-http-legacy.generator.log)):

```text
mode attack-http-legacy done, 300 sends
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1498-loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-http-legacy` with the copy as `<lab-dir>`. It regenerates `out/attack-http-legacy.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
