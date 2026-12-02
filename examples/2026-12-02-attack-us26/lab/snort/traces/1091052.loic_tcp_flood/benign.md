# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:21Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Browser-like keep-alive page loads, API calls, and POST requests whose small JSON body is sent in its own segment (python-requests style), at human pace; rules 1091052 and 1091053 stay silent.

| | |
|---|---|
| Mission | Produce LOIC TCP-flood traces (default and custom message) and a benign HTTP trace against one nginx web server |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) |
| Lab | `1091052.loic_tcp_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:25:07Z |
| Frames | 254 (ether, pcap) |
| Duration | 10.317888 seconds (first packet 2026-12-02 20:24:51.584468 UTC) |
| Size | 33690 bytes |
| SHA-256 | `2b2c802b33e1cffc0d2d5cb4cc6e9ef3f88e0f6e3bd02ffdd1824a61e83b1df9` |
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
  n0 -- "158 frames" --> n1
  n1 -- "96 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `96:08:f7:ad:ef:be` | `generator` (`python:3.12-slim`) | 158 | 96 | Docker, while the lab ran |
| Server | `172.24.0.1` | `c6:7b:d7:14:f0:5b` | `victim` (`nginx:1.27-alpine`) | 96 | 158 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (attack.mitre.org/techniques/T1498/001/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood (fetched 2026-12-02) |
| Other | — | no CVE (a flood exploits no vulnerability) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source NewEraCracker/LOIC src/XXPFlooder.cs (TCP branch) and src/frmMain.Designer.cs (default message "U dun goofed", port 80, 10 threads) → a stdlib Python re-implementation: 10 threads, each connects (NoDelay) and sends Data (+6 random A-Z when "append random chars" is set) in a loop with a Delay+1 ms pause; on a send error the thread reconnects. LOIC itself (a .NET WinForms GUI) is not run.

## What it contains

- **Protocol:** TCP 80 (LOIC payload is not HTTP; the server port is the LOIC default 80)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091052 and 1091053, snort.sh probe http_inspect stream_tcp
- **Mission scope:** LOIC TCP mode (XXPFlooder, protocol TCP) against an nginx web server on TCP 80, for Snort 3 rules sid 1091052 and 1091053 (issue #91, T1498.001)
- **Requested:** 2026-12-02: benign expectation filter corrected (tshark puts http.request on the frame that completes reassembly, i.e. the body segment, so "!http.request" hid the body segments); no regeneration.
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1498.001 TCP variant → attack.pcap, attack-custom.pcap, benign.pcap

### Exchange

30 of 254 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 51272 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.200 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [9] 0.201 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [11] 0.401 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [12] 0.401 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [14] 0.601 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [15] 0.601 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [17] 0.801 s HTTP GET /news.html HTTP/1.1
  p1-->>p0: [18] 0.801 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [23] 2.002 s TCP 45702 → 80 [SYN]
  p0->>p1: [26] 2.002 s HTTP GET / HTTP/1.1
  p1-->>p0: [28] 2.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 2.202 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [31] 2.202 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [33] 2.403 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [34] 2.403 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [36] 2.603 s HTTP GET /logo.png HTTP/1.1
  p1-->>p0: [37] 2.603 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [39] 2.803 s HTTP GET /news.html HTTP/1.1
  p1-->>p0: [40] 2.803 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [45] 4.004 s TCP 45712 → 80 [SYN]
  p0->>p1: [48] 4.006 s HTTP GET / HTTP/1.1
  p1-->>p0: [50] 4.006 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 4.207 s HTTP GET /style.css HTTP/1.1
  p1-->>p0: [53] 4.207 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [55] 4.407 s HTTP GET /app.js HTTP/1.1
  p1-->>p0: [56] 4.407 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [58] 4.607 s HTTP GET /logo.png HTTP/1.1
  Note over p0,p1: 224 more frame(s) not drawn, 159 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10"]
  y-axis "frames"
  bar [13, 6, 3, 0, 13, 6, 3, 0, 13, 6, 3, 0, 22, 22, 11, 22, 11, 30, 20, 30, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 188
  "HTTP" : 58
  "HTTP/JSON" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:254 bytes:29602
  ip                                     frames:254 bytes:29602
    tcp                                  frames:254 bytes:29602
      http                               frames:66 bytes:15514
        data-text-lines                  frames:27 bytes:7341
        media                            frames:6 bytes:1671
        json                             frames:8 bytes:696
          tcp.segments                   frames:8 bytes:696
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                96 13 kB         158 16 kB         254 29 kB         0.000000000        10.3179
```

Packets (first 40 of 254) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 51272 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194530180 TSecr=0 WS=128
    2   0.000025   172.24.0.1 → 172.24.0.2   TCP 74 80 → 51272 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135116637 TSecr=3194530180 WS=128
    3   0.000049   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194530181 TSecr=135116637
    4   0.000109   172.24.0.2 → 172.24.0.1   HTTP 284 GET / HTTP/1.1 
    5   0.000118   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51272 [ACK] Seq=1 Ack=219 Win=65024 Len=0 TSval=135116637 TSecr=3194530181
    6   0.000218   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
    7   0.000254   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=219 Ack=207 Win=64128 Len=0 TSval=3194530181 TSecr=135116637
    8   0.200428   172.24.0.2 → 172.24.0.1   HTTP 293 GET /style.css HTTP/1.1 
    9   0.200514   172.24.0.1 → 172.24.0.2   HTTP 271 HTTP/1.1 200 OK  (text/css)
   10   0.200541   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=446 Ack=412 Win=64128 Len=0 TSval=3194530381 TSecr=135116837
   11   0.400699   172.24.0.2 → 172.24.0.1   HTTP 290 GET /app.js HTTP/1.1 
   12   0.400776   172.24.0.1 → 172.24.0.2   HTTP 285 HTTP/1.1 200 OK  (application/javascript)
   13   0.400805   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=670 Ack=631 Win=64128 Len=0 TSval=3194530581 TSecr=135117037
   14   0.600969   172.24.0.2 → 172.24.0.1   HTTP 292 GET /logo.png HTTP/1.1 
   15   0.601058   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (image/png)
   16   0.601084   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=896 Ack=837 Win=64128 Len=0 TSval=3194530782 TSecr=135117238
   17   0.801238   172.24.0.2 → 172.24.0.1   HTTP 293 GET /news.html HTTP/1.1 
   18   0.801314   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   19   0.801337   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=1123 Ack=1043 Win=64128 Len=0 TSval=3194530982 TSecr=135117438
   20   1.001503   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [FIN, ACK] Seq=1123 Ack=1043 Win=64128 Len=0 TSval=3194531182 TSecr=135117438
   21   1.001580   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51272 [FIN, ACK] Seq=1043 Ack=1124 Win=64512 Len=0 TSval=135117638 TSecr=3194531182
   22   1.001602   172.24.0.2 → 172.24.0.1   TCP 66 51272 → 80 [ACK] Seq=1124 Ack=1044 Win=64128 Len=0 TSval=3194531182 TSecr=135117638
   23   2.001864   172.24.0.2 → 172.24.0.1   TCP 74 45702 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194532182 TSecr=0 WS=128
   24   2.001888   172.24.0.1 → 172.24.0.2   TCP 74 80 → 45702 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135118638 TSecr=3194532182 WS=128
   25   2.001909   172.24.0.2 → 172.24.0.1   TCP 66 45702 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194532182 TSecr=135118638
   26   2.001944   172.24.0.2 → 172.24.0.1   HTTP 284 GET / HTTP/1.1 
   27   2.001955   172.24.0.1 → 172.24.0.2   TCP 66 80 → 45702 [ACK] Seq=1 Ack=219 Win=65024 Len=0 TSval=135118638 TSecr=3194532182
   28   2.002100   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   29   2.002123   172.24.0.2 → 172.24.0.1   TCP 66 45702 → 80 [ACK] Seq=219 Ack=207 Win=64128 Len=0 TSval=3194532183 TSecr=135118639
   30   2.202321   172.24.0.2 → 172.24.0.1   HTTP 293 GET /style.css HTTP/1.1 
   31   2.202444   172.24.0.1 → 172.24.0.2   HTTP 271 HTTP/1.1 200 OK  (text/css)
   32   2.202468   172.24.0.2 → 172.24.0.1   TCP 66 45702 → 80 [ACK] Seq=446 Ack=412 Win=64128 Len=0 TSval=3194532383 TSecr=135118839
   33   2.402688   172.24.0.2 → 172.24.0.1   HTTP 290 GET /app.js HTTP/1.1 
   34   2.402797   172.24.0.1 → 172.24.0.2   HTTP 285 HTTP/1.1 200 OK  (application/javascript)
   35   2.402819   172.24.0.2 → 172.24.0.1   TCP 66 45702 → 80 [ACK] Seq=670 Ack=631 Win=64128 Len=0 TSval=3194532583 TSecr=135119039
   36   2.603046   172.24.0.2 → 172.24.0.1   HTTP 292 GET /logo.png HTTP/1.1 
   37   2.603155   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (image/png)
   38   2.603177   172.24.0.2 → 172.24.0.1   TCP 66 45702 → 80 [ACK] Seq=896 Ack=837 Win=64128 Len=0 TSval=3194532784 TSecr=135119240
   39   2.803355   172.24.0.2 → 172.24.0.1   HTTP 293 GET /news.html HTTP/1.1 
   40   2.803431   172.24.0.1 → 172.24.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
… 214 more
```

</details>

## Mechanism: LOIC TCP flood (XXPFlooder, TCP mode)

**Who is who:** the attacker (or client) is the lab `generator` service, running loic_tcp.py (a stdlib re-implementation of LOIC's TCP flood loop) or an ordinary HTTP client; the victim is the `victim` service, nginx 1.27 on port 80. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC loop)
  participant V as Victim (nginx)
  loop 10 threads
    A->>V: connect
    loop 150 sends, 1 ms apart
      A->>V: message (no HTTP framing)
    end
  end
```

LOIC's TCP mode (XXPFlooder.cs) is a data flood on established connections, not a SYN flood: each thread connects and pushes the configured message (default "U dun goofed") again and again. A detector keys on the default message, or, for any message, on connections to a web port whose first data is not an HTTP request. On port 80 Snort 3 hands the stream to http_inspect, which reassembles it, so per-segment counts are not visible to rules (feasibility finding).

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  C->>V: 3 keep-alive page loads
  loop 8 times
    C->>V: POST header block, then a small JSON body in its own segment
  end
  C->>V: 10 curl-style GETs
```

Real capture. Rules 1091052 and 1091053 stay silent.

### References

- [NewEraCracker/LOIC src/XXPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs) — TCP/UDP flood loop
- [NewEraCracker/LOIC src/frmMain.Designer.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs) — default message, port and threads
- [RFC 9112 section 3](https://www.rfc-editor.org/rfc/rfc9112#section-3) — an HTTP/1.1 request starts with a request line
- [MITRE ATT&CK T1498.001](https://attack.mitre.org/techniques/T1498/001/) — Direct Network Flood
- [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) — TCP Flood

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.method == \"POST\"", "min": 5, "claim": "POST requests"},
  {"filter": "tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64", "min": 5, "claim": "small body-only segments (near miss for rule 1091053; each header block is larger than 64 bytes, so these are the POST bodies)"},
  {"filter": "tcp.payload contains \"U dun goofed\"", "max": 0, "claim": "no LOIC message"},
  {"filter": "tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64", "window": 1, "max": 200, "claim": "under the rule 1091053 threshold"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 254 frames (1..20000)
- PASS 'http.request' matches 33 frame(s), expected 20..∞
- PASS 'http' matches 66 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.method == "POST"' matches 8 frame(s), expected 5..∞ [claim: POST requests]
- PASS 'tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64' matches 8 frame(s), expected 5..∞ [claim: small body-only segments (near miss for rule 1091053; each header block is larger than 64 bytes, so these are the POST bodies)]
- PASS 'tcp.payload contains "U dun goofed"' matches 0 frame(s), expected 0..0 [claim: no LOIC message]
- PASS 'tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64' matches 8 frame(s), at most 4 in any 1 s window, expected 0..200 in 1 s [claim: under the rule 1091053 threshold]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on a rate (detection_filter) and on segment sizes, so real TCP segmentation and timing are needed
- **Server/client:** victim nginx:1.27-alpine; generator python:3.12-slim running loic_tcp.py (stdlib)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic_tcp.py victim benign` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `d70a7b590a6b7135…` | same |
| [`loic_tcp.py`](../loic_tcp.py) | `8fb69c8939d57364…` | same |
| [`nginx.conf`](../nginx.conf) | `3a97bdeaade81024…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091052.loic_tcp_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
