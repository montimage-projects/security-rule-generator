# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:28:19Z; regenerate with: cyberlab doc <lab> benign.pcap -->

3 browser page loads, 15 curl-like requests one per second, 40 short interactive writes over 12 s, one 200 kB upload; rules 1092040-1092042 stay silent.

| | |
|---|---|
| Mission | Traces of the LOIC HTTP flood and TCP flood against one web server, re-implemented from the LOIC source, plus ordinary web, polling, interactive and upload traffic, for Suricata rules 1092040-1092042 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `t1498-loic` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:28:16Z |
| Frames | 345 (ether, pcap) |
| Duration | 30.975260 seconds (first packet 2026-12-02 20:27:37.514918 UTC) |
| Size | 242102 bytes |
| SHA-256 | `d4bdf16c1633fbd201689013a1d5a527fd9f6e0485be6b1458096f80b91c7f34` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "202 frames" --> n1
  n1 -- "143 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `d2:4e:23:d5:a4:7c` | `generator` (`python:3.12-slim`) | 202 | 143 | Docker, while the lab ran |
| Server | `172.22.0.1` | `46:48:51:5a:49:ea` | `victim` (`nginx:1.27-alpine`) | 143 | 202 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 345 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 37190 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [8] 0.051 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [9] 0.051 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [11] 0.101 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [12] 0.101 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [14] 0.152 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [15] 0.152 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [17] 0.202 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [18] 0.203 s HTTP HTTP/1.1 200 OK  (image/x-icon)
  p0->>p1: [20] 0.253 s HTTP GET /news HTTP/1.1
  p1-->>p0: [21] 0.253 s HTTP HTTP/1.1 200 OK
  p0->>p1: [26] 1.304 s TCP 37202 → 80 [SYN]
  p0->>p1: [29] 1.304 s HTTP GET / HTTP/1.1
  p1-->>p0: [31] 1.304 s HTTP HTTP/1.1 200 OK
  p0->>p1: [33] 1.355 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [34] 1.355 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [36] 1.405 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [37] 1.406 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [39] 1.456 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [40] 1.456 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [42] 1.507 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [43] 1.507 s HTTP HTTP/1.1 200 OK  (image/x-icon)
  p0->>p1: [45] 1.557 s HTTP GET /news HTTP/1.1
  p1-->>p0: [46] 1.557 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 2.608 s TCP 37206 → 80 [SYN]
  p0->>p1: [54] 2.609 s HTTP GET / HTTP/1.1
  p1-->>p0: [56] 2.609 s HTTP HTTP/1.1 200 OK
  p0->>p1: [58] 2.659 s HTTP GET /style.css HTTP/1.1
  Note over p0,p1: 315 more frame(s) not drawn, 202 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30"]
  y-axis "frames"
  bar [50, 35, 20, 20, 20, 20, 20, 20, 20, 15, 14, 12, 14, 14, 16, 35]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 271
  "HTTP" : 74
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:345 bytes:236558
  ip                                     frames:345 bytes:236558
    tcp                                  frames:345 bytes:236558
      http                               frames:74 bytes:18048
        data                             frames:24 bytes:5635
          tcp.segments                   frames:1 bytes:345
        data-text-lines                  frames:5 bytes:1094
          tcp.segments                   frames:1 bytes:77
            http                         frames:1 bytes:77
        media                            frames:9 bytes:1983
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               143 15 kB         202 221 kB        345 236 kB        0.000000000        30.9753
```

Packets (first 40 of 345) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 37190 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760302913 TSecr=0 WS=128
    2   0.000033   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37190 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076639552 TSecr=2760302913 WS=128
    3   0.000057   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760302913 TSecr=4076639552
    4   0.000135   172.22.0.2 → 172.22.0.1   HTTP 382 GET / HTTP/1.1 
    5   0.000143   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37190 [ACK] Seq=1 Ack=317 Win=64896 Len=0 TSval=4076639552 TSecr=2760302913
    6   0.000422   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000446   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=317 Ack=165 Win=64128 Len=0 TSval=2760302913 TSecr=4076639552
    8   0.050730   172.22.0.2 → 172.22.0.1   HTTP 391 GET /style.css HTTP/1.1 
    9   0.050847   172.22.0.1 → 172.22.0.2   HTTP 214 HTTP/1.1 200 OK  (text/css)
   10   0.050863   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=642 Ack=313 Win=64128 Len=0 TSval=2760302964 TSecr=4076639603
   11   0.101122   172.22.0.2 → 172.22.0.1   HTTP 388 GET /app.js HTTP/1.1 
   12   0.101289   172.22.0.1 → 172.22.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   13   0.101314   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=964 Ack=475 Win=64128 Len=0 TSval=2760303014 TSecr=4076639653
   14   0.151560   172.22.0.2 → 172.22.0.1   HTTP 390 GET /logo.png HTTP/1.1 
   15   0.152071   172.22.0.1 → 172.22.0.2   HTTP 215 HTTP/1.1 200 OK  (image/png)
   16   0.152116   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=1288 Ack=624 Win=64128 Len=0 TSval=2760303065 TSecr=4076639704
   17   0.202419   172.22.0.2 → 172.22.0.1   HTTP 393 GET /favicon.ico HTTP/1.1 
   18   0.202536   172.22.0.1 → 172.22.0.2   HTTP 218 HTTP/1.1 200 OK  (image/x-icon)
   19   0.202554   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=1615 Ack=776 Win=64128 Len=0 TSval=2760303116 TSecr=4076639755
   20   0.252874   172.22.0.2 → 172.22.0.1   HTTP 386 GET /news HTTP/1.1 
   21   0.253053   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   22   0.253080   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=1935 Ack=940 Win=64128 Len=0 TSval=2760303166 TSecr=4076639805
   23   0.303249   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [FIN, ACK] Seq=1935 Ack=940 Win=64128 Len=0 TSval=2760303216 TSecr=4076639805
   24   0.303388   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37190 [FIN, ACK] Seq=940 Ack=1936 Win=64128 Len=0 TSval=4076639855 TSecr=2760303216
   25   0.303420   172.22.0.2 → 172.22.0.1   TCP 66 37190 → 80 [ACK] Seq=1936 Ack=941 Win=64128 Len=0 TSval=2760303216 TSecr=4076639855
   26   1.304016   172.22.0.2 → 172.22.0.1   TCP 74 37202 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760304217 TSecr=0 WS=128
   27   1.304046   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37202 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076640856 TSecr=2760304217 WS=128
   28   1.304069   172.22.0.2 → 172.22.0.1   TCP 66 37202 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760304217 TSecr=4076640856
   29   1.304137   172.22.0.2 → 172.22.0.1   HTTP 382 GET / HTTP/1.1 
   30   1.304144   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37202 [ACK] Seq=1 Ack=317 Win=64896 Len=0 TSval=4076640856 TSecr=2760304217
   31   1.304449   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   32   1.304467   172.22.0.2 → 172.22.0.1   TCP 66 37202 → 80 [ACK] Seq=317 Ack=165 Win=64128 Len=0 TSval=2760304217 TSecr=4076640856
   33   1.354839   172.22.0.2 → 172.22.0.1   HTTP 391 GET /style.css HTTP/1.1 
   34   1.354980   172.22.0.1 → 172.22.0.2   HTTP 214 HTTP/1.1 200 OK  (text/css)
   35   1.355003   172.22.0.2 → 172.22.0.1   TCP 66 37202 → 80 [ACK] Seq=642 Ack=313 Win=64128 Len=0 TSval=2760304268 TSecr=4076640907
   36   1.405489   172.22.0.2 → 172.22.0.1   HTTP 388 GET /app.js HTTP/1.1 
   37   1.405711   172.22.0.1 → 172.22.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   38   1.405737   172.22.0.2 → 172.22.0.1   TCP 66 37202 → 80 [ACK] Seq=964 Ack=475 Win=64128 Len=0 TSval=2760304319 TSecr=4076640958
   39   1.456166   172.22.0.2 → 172.22.0.1   HTTP 390 GET /logo.png HTTP/1.1 
   40   1.456330   172.22.0.1 → 172.22.0.2   HTTP 215 HTTP/1.1 200 OK  (image/png)
… 305 more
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

Normal web use, a 1/s poller with curl's header set, an interactive session, an upload.

```mermaid
flowchart LR
  U[users] -->|page loads, /health x15, 40 keystrokes, 200 kB POST| V[victim]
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
  {"filter": "http.request", "min": 34},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.user_agent contains \"curl/\"", "min": 15, "max": 15, "claim": "15 curl-like requests, one per second"},
  {"filter": "http.accept_language", "min": 18, "claim": "browser page loads with full headers"},
  {"filter": "tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80", "min": 40, "max": 120, "claim": "40 short interactive writes, spread over 12 s"},
  {"filter": "tcp.payload contains \"U dun goofed\"", "max": 0},
  {"filter": "tcp.len > 1000", "min": 10, "claim": "one bulk upload"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 345 frames (1..10000)
- PASS 'http.request' matches 35 frame(s), expected 34..∞
- PASS 'http' matches 74 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.user_agent contains "curl/"' matches 15 frame(s), expected 15..15 [claim: 15 curl-like requests, one per second]
- PASS 'http.accept_language' matches 18 frame(s), expected 18..∞ [claim: browser page loads with full headers]
- PASS 'tcp.len > 0 && tcp.len < 100 && tcp.dstport == 80' matches 56 frame(s), expected 40..120 [claim: 40 short interactive writes, spread over 12 s]
- PASS 'tcp.payload contains "U dun goofed"' matches 0 frame(s), expected 0..0
- PASS 'tcp.len > 1000' matches 12 frame(s), expected 10..∞ [claim: one bulk upload]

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

- **Generator:** lab — the rules count requests and segments in a time window, so the traces need real timing and real TCP segmentation from a real server stack
- **Server/client:** victim nginx:1.27-alpine (short 200 reply); generator python:3.12-slim running loic.py (re-implementation of LOIC, standard library)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic.py victim benign` |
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

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
mode benign done, 0 sends
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1498-loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
