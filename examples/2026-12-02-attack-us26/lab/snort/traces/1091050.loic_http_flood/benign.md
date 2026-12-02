# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:12:37Z; regenerate with: cyberlab doc <lab> benign.pcap -->

3 browser page loads (Firefox-like headers incl. Accept-Language/Accept-Encoding/Connection keep-alive, 6 objects each on 2 keep-alive connections), 5 curl-like and 5 python-requests-like API calls, at human pace; rules 1091050 and 1091051 stay silent.

| | |
|---|---|
| Mission | Produce LOIC HTTP-flood traces (both LOIC header generations) and a benign browser-like trace against one nginx web server |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) |
| Lab | `1091050.loic_http_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:21:16Z |
| Frames | 196 (ether, pcap) |
| Duration | 10.811731 seconds (first packet 2026-12-02 20:21:00.377246 UTC) |
| Size | 28430 bytes |
| SHA-256 | `1171b7b75342fd4cd66b8e37db3261f6554ec4ab5fd32d799466114a0b54d24e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.24.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.24.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.24.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.24.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "120 frames" --> n1
  n1 -- "76 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `22:45:69:e7:6a:5d` | `generator` (`python:3.12-slim`) | 120 | 76 | Docker, while the lab ran |
| Server | `172.24.0.1` | `be:e3:ea:80:64:9f` | `victim` (`nginx:1.27-alpine`) | 76 | 120 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) | HTTP Flood (capec.mitre.org/data/definitions/488.html, fetched 2026-12-02 with fetch_intel.py |
| Other | — | no CVE (a flood exploits no vulnerability) |
| Other | — | see rulegen/snort.md) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source NewEraCracker/LOIC src/HTTPFlooder.cs + src/Functions.cs RandomHttpHeader (v2.9.9.9, 2016) and HTTPFlooder.cs at e1bca74cae (older generation, MSIE 6.0 UA) → a stdlib Python re-implementation of the flood loop: 10 threads, one GET per new TCP connection (NoDelay), read up to 128 bytes of the reply, close, sleep Delay+1 ms. LOIC itself (a .NET WinForms GUI) is not run.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80 (cleartext)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091050 and 1091051, snort.sh probe http_inspect stream_tcp
- **Mission scope:** LOIC HTTP flood (HTTPFlooder) against an nginx web server on TCP 80, for Snort 3 rules sid 1091050 and 1091051 (issue #91, T1498.001)
- **Requested:** 2026-12-02: benign expectation corrected: the brief wrongly excluded every Host/User-Agent/Accept-only request; curl sends that shape legitimately, so the check now keys on the browser User-Agent (no regeneration).
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1498.001 HTTP variant → attack.pcap, attack-v2010.pcap, benign.pcap

### Exchange

30 of 196 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 38024 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 38026 → 80 [SYN]
  p0->>p1: [7] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [9] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.150 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [13] 0.150 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [15] 0.301 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [16] 0.301 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [18] 0.451 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [19] 0.451 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [21] 0.601 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [22] 0.601 s HTTP HTTP/1.1 200 OK  (image/x-icon)
  p0->>p1: [24] 0.751 s HTTP GET /news.html HTTP/1.1
  p1-->>p0: [25] 0.751 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [33] 2.402 s TCP 38038 → 80 [SYN]
  p0->>p1: [36] 2.402 s TCP 38046 → 80 [SYN]
  p0->>p1: [39] 2.402 s HTTP GET / HTTP/1.1
  p1-->>p0: [41] 2.402 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [43] 2.552 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [45] 2.553 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [47] 2.703 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [48] 2.703 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [50] 2.853 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [51] 2.853 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [53] 3.003 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [54] 3.003 s HTTP HTTP/1.1 200 OK  (image/x-icon)
  p0->>p1: [56] 3.154 s HTTP GET /news.html HTTP/1.1
  p1-->>p0: [57] 3.154 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [65] 4.804 s TCP 56156 → 80 [SYN]
  p0->>p1: [68] 4.804 s TCP 56164 → 80 [SYN]
  Note over p0,p1: 166 more frame(s) not drawn, 124 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5"]
  y-axis "frames"
  bar [20, 12, 0, 0, 10, 10, 12, 0, 0, 14, 9, 9, 0, 0, 10, 10, 20, 10, 10, 10, 20, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 140
  "HTTP" : 56
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:196 bytes:25270
  ip                                     frames:196 bytes:25270
    tcp                                  frames:196 bytes:25270
      http                               frames:56 bytes:15774
        data-text-lines                  frames:19 bytes:5165
        media                            frames:9 bytes:2496
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                76 10 kB         120 14 kB         196 25 kB         0.000000000        10.8117
```

Packets (first 40 of 196) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 38024 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194298973 TSecr=0 WS=128
    2   0.000015   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38024 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=134885429 TSecr=3194298973 WS=128
    3   0.000026   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194298973 TSecr=134885429
    4   0.000074   172.24.0.2 → 172.24.0.1   TCP 74 38026 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194298973 TSecr=0 WS=128
    5   0.000079   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38026 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=134885429 TSecr=3194298973 WS=128
    6   0.000084   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194298973 TSecr=134885429
    7   0.000108   172.24.0.2 → 172.24.0.1   HTTP 374 GET / HTTP/1.1 
    8   0.000113   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38024 [ACK] Seq=1 Ack=309 Win=64896 Len=0 TSval=134885429 TSecr=3194298973
    9   0.000183   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   10   0.000195   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [ACK] Seq=309 Ack=207 Win=64128 Len=0 TSval=3194298974 TSecr=134885430
   11   0.150337   172.24.0.2 → 172.24.0.1   HTTP 338 GET /style.css HTTP/1.1 
   12   0.150348   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38026 [ACK] Seq=1 Ack=273 Win=64896 Len=0 TSval=134885580 TSecr=3194299124
   13   0.150392   172.24.0.1 → 172.24.0.2   HTTP 271 HTTP/1.1 200 OK  (text/css)
   14   0.150401   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [ACK] Seq=273 Ack=206 Win=64128 Len=0 TSval=3194299124 TSecr=134885580
   15   0.300536   172.24.0.2 → 172.24.0.1   HTTP 320 GET /app.js HTTP/1.1 
   16   0.300627   172.24.0.1 → 172.24.0.2   HTTP 285 HTTP/1.1 200 OK  (application/javascript)
   17   0.300644   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [ACK] Seq=563 Ack=426 Win=64128 Len=0 TSval=3194299274 TSecr=134885730
   18   0.450771   172.24.0.2 → 172.24.0.1   HTTP 344 GET /logo.png HTTP/1.1 
   19   0.450852   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (image/png)
   20   0.450866   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [ACK] Seq=551 Ack=412 Win=64128 Len=0 TSval=3194299424 TSecr=134885880
   21   0.601013   172.24.0.2 → 172.24.0.1   HTTP 347 GET /favicon.ico HTTP/1.1 
   22   0.601080   172.24.0.1 → 172.24.0.2   HTTP 275 HTTP/1.1 200 OK  (image/x-icon)
   23   0.601110   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [ACK] Seq=844 Ack=635 Win=64128 Len=0 TSval=3194299574 TSecr=134886030
   24   0.751283   172.24.0.2 → 172.24.0.1   HTTP 383 GET /news.html HTTP/1.1 
   25   0.751352   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   26   0.751371   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [ACK] Seq=868 Ack=618 Win=64128 Len=0 TSval=3194299725 TSecr=134886181
   27   0.901654   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [FIN, ACK] Seq=844 Ack=635 Win=64128 Len=0 TSval=3194299875 TSecr=134886030
   28   0.901721   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [FIN, ACK] Seq=868 Ack=618 Win=64128 Len=0 TSval=3194299875 TSecr=134886181
   29   0.901734   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38024 [FIN, ACK] Seq=635 Ack=845 Win=64512 Len=0 TSval=134886331 TSecr=3194299875
   30   0.901779   172.24.0.2 → 172.24.0.1   TCP 66 38024 → 80 [ACK] Seq=845 Ack=636 Win=64128 Len=0 TSval=3194299875 TSecr=134886331
   31   0.901829   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38026 [FIN, ACK] Seq=618 Ack=869 Win=64384 Len=0 TSval=134886331 TSecr=3194299875
   32   0.901846   172.24.0.2 → 172.24.0.1   TCP 66 38026 → 80 [ACK] Seq=869 Ack=619 Win=64128 Len=0 TSval=3194299875 TSecr=134886331
   33   2.401941   172.24.0.2 → 172.24.0.1   TCP 74 38038 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194301375 TSecr=0 WS=128
   34   2.401962   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38038 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=134887831 TSecr=3194301375 WS=128
   35   2.401981   172.24.0.2 → 172.24.0.1   TCP 66 38038 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194301375 TSecr=134887831
   36   2.402041   172.24.0.2 → 172.24.0.1   TCP 74 38046 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194301375 TSecr=0 WS=128
   37   2.402052   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38046 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=134887831 TSecr=3194301375 WS=128
   38   2.402064   172.24.0.2 → 172.24.0.1   TCP 66 38046 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194301375 TSecr=134887831
   39   2.402100   172.24.0.2 → 172.24.0.1   HTTP 374 GET / HTTP/1.1 
   40   2.402109   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38038 [ACK] Seq=1 Ack=309 Win=64896 Len=0 TSval=134887831 TSecr=3194301375
… 156 more
```

</details>

## Mechanism: LOIC HTTP flood (HTTPFlooder)

**Who is who:** the attacker (or client) is the lab `generator` service, running loic_http.py (a stdlib re-implementation of LOIC's HTTP flood loop) or a browser-like client; the victim is the `victim` service, nginx 1.27 serving a short static page on port 80. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC loop)
  participant V as Victim (nginx)
  loop 10 threads, 30 times each
    A->>V: SYN, handshake
    A->>V: GET / with Host, User-Agent, Accept only
    V-->>A: 200 OK, first 128 bytes read
    A->>V: close
  end
```

LOIC's HTTP mode (HTTPFlooder.cs) opens a new TCP connection for every request, sends a request built by Functions.RandomHttpHeader and drops the connection after reading at most 128 bytes, in 10 threads with a 1 ms pause. A detector keys on the unusual header block (a browser User-Agent with none of the headers a browser adds) and on the rate of new connections from one source. This lab runs the same loop in Python against nginx; LOIC itself (a Windows GUI) is not run, so the exact rate of a real LOIC is not reproduced.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  loop 3 page loads on 2 keep-alive connections
    C->>V: GET objects with full browser headers
    V-->>C: 200
  end
  loop 5 times
    C->>V: curl-style GET, then python-requests-style GET
  end
```

Real capture. Rules 1091050 and 1091051 stay silent: browser headers are complete, curl does not claim to be Firefox, and at most 3 new connections per second.

### References

- [NewEraCracker/LOIC src/HTTPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs) — the flood loop
- [NewEraCracker/LOIC src/Functions.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs) — RandomHttpHeader and RandomUserAgent
- [LOIC HTTPFlooder.cs at e1bca74cae](https://github.com/NewEraCracker/LOIC/blob/e1bca74cae/src/HTTPFlooder.cs) — older header generation
- [MITRE ATT&CK T1498.001](https://attack.mitre.org/techniques/T1498/001/) — Network Denial of Service: Direct Network Flood
- [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) — HTTP Flood

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.accept_language", "min": 18, "claim": "browser page loads carry Accept-Language"},
  {"filter": "http.user_agent contains \"MSIE 6.0\" || (http.user_agent contains \"Firefox\" && !http.accept_language)", "max": 0, "claim": "no LOIC header block (a Firefox or MSIE 6.0 User-Agent without the headers a browser sends); curl-style requests with Host/User-Agent/Accept only are allowed and present"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 80", "window": 1, "max": 50, "claim": "under the rule 1091051 SYN threshold"},
  {"filter": "http.request", "window": 1, "max": 20, "claim": "under the rule 1091050 request threshold"},
  {"filter": "http.user_agent contains \"curl/\"", "min": 5, "claim": "curl-like requests (Host, User-Agent, Accept: */* only) as a near miss"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 196 frames (1..20000)
- PASS 'http.request' matches 28 frame(s), expected 20..∞
- PASS 'http' matches 56 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.accept_language' matches 18 frame(s), expected 18..∞ [claim: browser page loads carry Accept-Language]
- PASS 'http.user_agent contains "MSIE 6.0" || (http.user_agent contains "Firefox" && !http.accept_language)' matches 0 frame(s), expected 0..0 [claim: no LOIC header block (a Firefox or MSIE 6.0 User-Agent without the headers a browser sends); curl-style requests with Host/User-Agent/Accept only are allowed and present]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 80' matches 16 frame(s), at most 3 in any 1 s window, expected 0..50 in 1 s [claim: under the rule 1091051 SYN threshold]
- PASS 'http.request' matches 28 frame(s), at most 6 in any 1 s window, expected 0..20 in 1 s [claim: under the rule 1091050 request threshold]
- PASS 'http.user_agent contains "curl/"' matches 5 frame(s), expected 5..∞ [claim: curl-like requests (Host, User-Agent, Accept: */* only) as a near miss]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on a rate (detection_filter), so real TCP handshakes and real timing are needed
- **Server/client:** victim nginx:1.27-alpine (small static reply); generator python:3.12-slim running loic_http.py (stdlib)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic_http.py victim benign` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `572244fc50c0d116…` | same |
| [`loic_http.py`](../loic_http.py) | `c3439dada13a2ff4…` | same |
| [`nginx.conf`](../nginx.conf) | `3a97bdeaade81024…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091050.loic_http_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
