# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:32:11Z; regenerate with: cyberlab doc <lab> benign.pcap -->

6 page loads of 31 requests over 6 keep-alive connections, 0.8 s apart, then one 300 KB upload; rule 276 stays silent (under 100 requests per second).

| | |
|---|---|
| Mission | LOIC HTTP flood against one web server, and normal browser page loads plus an upload to the same server, for MMT rule 276 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) |
| Lab | `276.loic_http_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:30:04Z |
| Frames | 747 (ether, pcap) |
| Duration | 4.915156 seconds (first packet 2026-12-02 20:29:49.827609 UTC) |
| Size | 451394 bytes |
| SHA-256 | `9f0f484141cf2b0780802e2ad971dbb2892ddfc68ce0080968e20f4fbab92a42` |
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
  n0 -- "418 frames" --> n1
  n1 -- "329 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `3a:ea:ba:33:f9:b0` | `generator` (`python:3.12-slim`) | 418 | 329 | Docker, while the lab ran |
| Server | `172.22.0.1` | `5a:e2:a4:56:a5:95` | `victim` (`nginx:1.27-alpine`) | 329 | 418 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood |
| Attack pattern (CAPEC) | [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) | HTTP DoS (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (a flood exploits nothing) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source, NewEraCracker/LOIC master src/HTTPFlooder.cs and src/Functions.cs RandomHttpHeader (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread repeats the C# loop: new connection, one GET with LOIC's exact header set and random Firefox 36-46 user agent, close, sleep Delay+1 ms. Departure: an emulator, not the WinForms binary; speed slider 20 instead of 0 so 1.5 s of flood stays under 1 MB

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rule 276, probe_attrs.sh on tcp.p_payload
- **Mission scope:** LOIC HTTP flooding (HTTPFlooder) against an nginx victim, for an mmt-security flood rule (issue #91, T1498.001 HTTP)
- **Requested:** 2026-12-02: issue #91 T1498.001 HTTP flood rule 276 needs LOIC HTTP traces → attack.pcap, benign.pcap

### Exchange

30 of 747 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 48708 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.002 s TCP 48710 → 80 [SYN]
  p0->>p1: [14] 0.002 s HTTP GET /static/asset00.js HTTP/1.1
  p0->>p1: [16] 0.002 s TCP 48724 → 80 [SYN]
  p1-->>p0: [19] 0.002 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [21] 0.002 s HTTP GET /static/asset01.js HTTP/1.1
  p1-->>p0: [23] 0.002 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [25] 0.003 s HTTP GET /static/asset06.js HTTP/1.1
  p0->>p1: [26] 0.003 s TCP 48734 → 80 [SYN]
  p1-->>p0: [29] 0.003 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [30] 0.003 s TCP 48748 → 80 [SYN]
  p0->>p1: [33] 0.003 s TCP 48750 → 80 [SYN]
  p0->>p1: [36] 0.004 s TCP 48758 → 80 [SYN]
  p0->>p1: [39] 0.004 s HTTP GET /static/asset03.js HTTP/1.1
  p0->>p1: [40] 0.004 s HTTP GET /static/asset04.js HTTP/1.1
  p1-->>p0: [43] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [45] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [47] 0.004 s HTTP GET /static/asset12.js HTTP/1.1
  p1-->>p0: [48] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [49] 0.004 s HTTP GET /static/asset10.js HTTP/1.1
  p1-->>p0: [50] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [51] 0.004 s HTTP GET /static/asset02.js HTTP/1.1
  p1-->>p0: [53] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [55] 0.005 s HTTP GET /static/asset16.js HTTP/1.1
  p1-->>p0: [56] 0.005 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [57] 0.005 s HTTP GET /static/asset07.js HTTP/1.1
  p1-->>p0: [58] 0.005 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [59] 0.005 s HTTP GET /static/asset18.js HTTP/1.1
  Note over p0,p1: 717 more frame(s) not drawn, 314 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 39]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 374
  "TCP" : 373
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:747 bytes:439418
  ip                                     frames:747 bytes:439418
    tcp                                  frames:747 bytes:439418
      http                               frames:374 bytes:121272
        data-text-lines                  frames:6 bytes:1290
        media                            frames:180 bytes:41040
        data                             frames:2 bytes:15000
          tcp.segments                   frames:1 bytes:14770
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               329 52 kB         418 387 kB        747 439 kB        0.000000000         4.9152
```

Packets (first 40 of 747) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 48708 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435226 TSecr=0 WS=128
    2   0.000020   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48708 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771865 TSecr=2760435226 WS=128
    3   0.000037   172.22.0.2 → 172.22.0.1   TCP 66 48708 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435226 TSecr=4076771865
    4   0.000097   172.22.0.2 → 172.22.0.1   HTTP 337 GET /index.html HTTP/1.1 
    5   0.000103   172.22.0.1 → 172.22.0.2   TCP 66 80 → 48708 [ACK] Seq=1 Ack=272 Win=64896 Len=0 TSval=4076771865 TSecr=2760435226
    6   0.000282   172.22.0.1 → 172.22.0.2   HTTP 215 HTTP/1.1 200 OK  (text/html)
    7   0.000322   172.22.0.2 → 172.22.0.1   TCP 66 48708 → 80 [ACK] Seq=272 Ack=150 Win=64128 Len=0 TSval=2760435226 TSecr=4076771865
    8   0.000832   172.22.0.2 → 172.22.0.1   TCP 66 48708 → 80 [FIN, ACK] Seq=272 Ack=150 Win=64128 Len=0 TSval=2760435227 TSecr=4076771865
    9   0.000882   172.22.0.1 → 172.22.0.2   TCP 66 80 → 48708 [FIN, ACK] Seq=150 Ack=273 Win=64896 Len=0 TSval=4076771866 TSecr=2760435227
   10   0.000910   172.22.0.2 → 172.22.0.1   TCP 66 48708 → 80 [ACK] Seq=273 Ack=151 Win=64128 Len=0 TSval=2760435227 TSecr=4076771866
   11   0.001886   172.22.0.2 → 172.22.0.1   TCP 74 48710 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435228 TSecr=0 WS=128
   12   0.001907   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48710 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771867 TSecr=2760435228 WS=128
   13   0.001924   172.22.0.2 → 172.22.0.1   TCP 66 48710 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435228 TSecr=4076771867
   14   0.002095   172.22.0.2 → 172.22.0.1   HTTP 344 GET /static/asset00.js HTTP/1.1 
   15   0.002104   172.22.0.1 → 172.22.0.2   TCP 66 80 → 48710 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=4076771867 TSecr=2760435228
   16   0.002130   172.22.0.2 → 172.22.0.1   TCP 74 48724 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435228 TSecr=0 WS=128
   17   0.002147   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48724 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771867 TSecr=2760435228 WS=128
   18   0.002164   172.22.0.2 → 172.22.0.1   TCP 66 48724 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435228 TSecr=4076771867
   19   0.002196   172.22.0.1 → 172.22.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   20   0.002204   172.22.0.2 → 172.22.0.1   TCP 66 48710 → 80 [ACK] Seq=279 Ack=163 Win=64128 Len=0 TSval=2760435228 TSecr=4076771867
   21   0.002211   172.22.0.2 → 172.22.0.1   HTTP 344 GET /static/asset01.js HTTP/1.1 
   22   0.002217   172.22.0.1 → 172.22.0.2   TCP 66 80 → 48724 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=4076771867 TSecr=2760435228
   23   0.002374   172.22.0.1 → 172.22.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   24   0.002389   172.22.0.2 → 172.22.0.1   TCP 66 48724 → 80 [ACK] Seq=279 Ack=163 Win=64128 Len=0 TSval=2760435228 TSecr=4076771867
   25   0.002865   172.22.0.2 → 172.22.0.1   HTTP 344 GET /static/asset06.js HTTP/1.1 
   26   0.002899   172.22.0.2 → 172.22.0.1   TCP 74 48734 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435229 TSecr=0 WS=128
   27   0.002913   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48734 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771868 TSecr=2760435229 WS=128
   28   0.002934   172.22.0.2 → 172.22.0.1   TCP 66 48734 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435229 TSecr=4076771868
   29   0.003031   172.22.0.1 → 172.22.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   30   0.003040   172.22.0.2 → 172.22.0.1   TCP 74 48748 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435229 TSecr=0 WS=128
   31   0.003049   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48748 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771868 TSecr=2760435229 WS=128
   32   0.003060   172.22.0.2 → 172.22.0.1   TCP 66 48748 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435229 TSecr=4076771868
   33   0.003071   172.22.0.2 → 172.22.0.1   TCP 74 48750 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435229 TSecr=0 WS=128
   34   0.003088   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48750 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771868 TSecr=2760435229 WS=128
   35   0.003107   172.22.0.2 → 172.22.0.1   TCP 66 48750 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435229 TSecr=4076771868
   36   0.003651   172.22.0.2 → 172.22.0.1   TCP 74 48758 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760435229 TSecr=0 WS=128
   37   0.003664   172.22.0.1 → 172.22.0.2   TCP 74 80 → 48758 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076771868 TSecr=2760435229 WS=128
   38   0.003675   172.22.0.2 → 172.22.0.1   TCP 66 48758 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760435229 TSecr=4076771868
   39   0.003686   172.22.0.2 → 172.22.0.1   HTTP 344 GET /static/asset03.js HTTP/1.1 
   40   0.003687   172.22.0.2 → 172.22.0.1   HTTP 344 GET /static/asset04.js HTTP/1.1
… 707 more
```

</details>

## Mechanism: LOIC HTTP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, for 1.5 s
    A->>V: SYN, handshake
    A->>V: GET / with Host, Firefox 36-46 User-Agent, Accept */* only
    A->>V: FIN, no wait for the reply
    Note over A: sleep Delay+1 ms, then a new connection
  end
```

LOIC's HTTP mode runs one loop per thread: open a new TCP connection, send one GET built by Functions.RandomHttpHeader (only Host, User-Agent and Accept headers), close the socket without waiting for the reply when "Wait for reply" is off, sleep Delay+1 ms, repeat. Ten threads by default. What a detector keys on: one client sending far more HTTP requests per second to one server port than a browser does, each on a fresh connection. Rule 276 counts request segments per source, server and port per second (100). The lab emulates the C# loop in Python with the same headers and pacing knobs; the speed slider is set to 20 so 1.5 s of traffic fits under 1 MB.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator, browser-like)
  participant S as Server (nginx)
  loop 6 page loads, 0.8 s apart
    C->>S: GET page, then 30 assets over 6 keep-alive connections
  end
  C->>S: POST 300 KB upload in large segments
```

Expected verdict: rule 276 stays silent, since a page load sends 31 requests in about a tenth of a second and the busiest second stays under 100. Real capture.

### References

- [LOIC HTTPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs) — the per-thread HTTP loop
- [LOIC Functions.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs) — RandomHttpHeader and RandomUserAgent
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 150},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "max": 60, "claim": "keep-alive: few connections"},
  {"filter": "http.request", "max": 99, "window": 1, "claim": "under 100 requests in any one second"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 747 frames (1..20000)
- PASS 'http.request' matches 187 frame(s), expected 150..∞
- PASS 'http' matches 374 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 43 frame(s), expected 0..60 [claim: keep-alive: few connections]
- PASS 'http.request' matches 187 frame(s), at most 62 in any 1 s window, expected 0..99 in 1 s [claim: under 100 requests in any one second]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule counts requests per second, so it needs a real TCP stack and a real server
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running loic_emu.py (stdlib)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `sh /lab/gen.sh` |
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
| [`benign_web.py`](../benign_web.py) | `bb1a3cabcf9e48fe…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `e4d3b1482fa3535e…` | same |
| [`gen.sh`](../gen.sh) | `7196799fb1f7a690…` | same |
| [`loic_emu.py`](../loic_emu.py) | `1ad71d2825a5044f…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |

Generator output (last 7 lines of [`benign.generator.log`](benign.generator.log)):

```text
page load 1 ok (31 requests)
page load 2 ok (31 requests)
page load 3 ok (31 requests)
page load 4 ok (31 requests)
page load 5 ok (31 requests)
page load 6 ok (31 requests)
upload 200 300 KB
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`276.loic_http_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
