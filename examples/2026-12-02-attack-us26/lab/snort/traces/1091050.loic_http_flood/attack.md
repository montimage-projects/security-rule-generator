# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:12:37Z; regenerate with: cyberlab doc <lab> attack.pcap -->

300 LOIC 2016-generation requests ("GET / HTTP/1.1", Host, random Firefox 36-46 User-Agent, Accept: */*, nothing else), one per connection, >50 SYN to port 80 in 1 s from one source; rule 1091050 (LOIC header block, >20 in 1 s by_src) fires; rule 1091051 (>50 SYN to an HTTP port in 1 s by_src) fires.

| | |
|---|---|
| Mission | Produce LOIC HTTP-flood traces (both LOIC header generations) and a benign browser-like trace against one nginx web server |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) |
| Lab | `1091050.loic_http_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:20:38Z |
| Frames | 2400 (ether, pcap) |
| Duration | 0.039969 seconds (first packet 2026-12-02 20:20:33.633898 UTC) |
| Size | 302994 bytes |
| SHA-256 | `911c6b7e93ab629a5eb67b0e54820712d280c863288685f38291adccc7013fcf` |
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
| Attacker | `172.22.0.2` | `ea:2f:c8:3d:39:f7` | `generator` (`python:3.12-slim`) | 1500 | 900 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `f6:40:a4:b0:9a:c3` | `victim` (`nginx:1.27-alpine`) | 900 | 1500 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1498.001 HTTP variant → attack.pcap, attack-v2010.pcap, benign.pcap

### Exchange

30 of 2400 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 57048 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 57058 → 80 [SYN]
  p0->>p1: [7] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [9] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [10] 0.000 s TCP 57070 → 80 [SYN]
  p0->>p1: [12] 0.000 s HTTP GET / HTTP/1.1
  p0->>p1: [15] 0.000 s TCP 57058 → 80 [RST, ACK]
  p1-->>p0: [17] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [19] 0.000 s TCP 57048 → 80 [RST, ACK]
  p0->>p1: [20] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [22] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [23] 0.001 s TCP 57072 → 80 [SYN]
  p0->>p1: [27] 0.001 s TCP 57088 → 80 [SYN]
  p0->>p1: [28] 0.001 s TCP 57098 → 80 [SYN]
  p0->>p1: [33] 0.001 s TCP 57112 → 80 [SYN]
  p0->>p1: [34] 0.001 s TCP 57070 → 80 [RST, ACK]
  p0->>p1: [37] 0.001 s HTTP GET / HTTP/1.1
  p0->>p1: [39] 0.001 s TCP 57126 → 80 [SYN]
  p1-->>p0: [42] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [43] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [46] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [48] 0.001 s HTTP GET / HTTP/1.1
  p0->>p1: [50] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [52] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [53] 0.001 s TCP 57072 → 80 [RST, ACK]
  p0->>p1: [55] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [57] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [59] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 0.001 s TCP 57136 → 80 [SYN]
  p0->>p1: [64] 0.001 s TCP 57126 → 80 [RST, ACK]
  Note over p0,p1: 2370 more frame(s) not drawn, 1200 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038"]
  y-axis "frames"
  bar [96, 126, 121, 101, 140, 147, 112, 124, 129, 130, 126, 86, 131, 119, 112, 128, 123, 112, 143, 94]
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
eth                                      frames:2400 bytes:264570
  ip                                     frames:2400 bytes:264570
    tcp                                  frames:2400 bytes:264570
      http                               frames:600 bytes:140970
        data-text-lines                  frames:300 bytes:81600
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               900 123 kB       1500 140 kB       2400 264 kB        0.000000000         0.0400
```

Packets (first 40 of 2400) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 57048 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879032 TSecr=0 WS=128
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57048 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215671 TSecr=2759879032 WS=128
    3   0.000019   172.22.0.2 → 172.22.0.1   TCP 74 57058 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879032 TSecr=0 WS=128
    4   0.000025   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57058 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215671 TSecr=2759879032 WS=128
    5   0.000041   172.22.0.2 → 172.22.0.1   TCP 66 57058 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879032 TSecr=4076215671
    6   0.000061   172.22.0.2 → 172.22.0.1   TCP 66 57048 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879032 TSecr=4076215671
    7   0.000121   172.22.0.2 → 172.22.0.1   HTTP 195 GET / HTTP/1.1 
    8   0.000131   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57058 [ACK] Seq=1 Ack=130 Win=65152 Len=0 TSval=4076215671 TSecr=2759879032
    9   0.000203   172.22.0.1 → 172.22.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   10   0.000221   172.22.0.2 → 172.22.0.1   TCP 74 57070 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879032 TSecr=0 WS=128
   11   0.000227   172.22.0.2 → 172.22.0.1   TCP 66 57058 → 80 [ACK] Seq=130 Ack=207 Win=64128 Len=0 TSval=2759879032 TSecr=4076215671
   12   0.000234   172.22.0.2 → 172.22.0.1   HTTP 194 GET / HTTP/1.1 
   13   0.000235   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57070 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215671 TSecr=2759879032 WS=128
   14   0.000240   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57048 [ACK] Seq=1 Ack=129 Win=65152 Len=0 TSval=4076215671 TSecr=2759879032
   15   0.000249   172.22.0.2 → 172.22.0.1   TCP 66 57058 → 80 [RST, ACK] Seq=130 Ack=207 Win=64128 Len=0 TSval=2759879032 TSecr=4076215671
   16   0.000249   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879032 TSecr=4076215671
   17   0.000275   172.22.0.1 → 172.22.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   18   0.000288   172.22.0.2 → 172.22.0.1   TCP 66 57048 → 80 [ACK] Seq=129 Ack=207 Win=64128 Len=0 TSval=2759879032 TSecr=4076215671
   19   0.000497   172.22.0.2 → 172.22.0.1   TCP 66 57048 → 80 [RST, ACK] Seq=129 Ack=207 Win=64128 Len=0 TSval=2759879032 TSecr=4076215671
   20   0.000586   172.22.0.2 → 172.22.0.1   HTTP 194 GET / HTTP/1.1 
   21   0.000595   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57070 [ACK] Seq=1 Ack=129 Win=65152 Len=0 TSval=4076215672 TSecr=2759879033
   22   0.000662   172.22.0.1 → 172.22.0.2   HTTP 272 HTTP/1.1 200 OK  (text/html)
   23   0.000672   172.22.0.2 → 172.22.0.1   TCP 74 57072 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879033 TSecr=0 WS=128
   24   0.000675   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [ACK] Seq=129 Ack=207 Win=64128 Len=0 TSval=2759879033 TSecr=4076215672
   25   0.000685   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57072 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215672 TSecr=2759879033 WS=128
   26   0.000699   172.22.0.2 → 172.22.0.1   TCP 66 57072 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879033 TSecr=4076215672
   27   0.000743   172.22.0.2 → 172.22.0.1   TCP 74 57088 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879033 TSecr=0 WS=128
   28   0.000744   172.22.0.2 → 172.22.0.1   TCP 74 57098 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879033 TSecr=0 WS=128
   29   0.000752   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57098 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215672 TSecr=2759879033 WS=128
   30   0.000756   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57088 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215672 TSecr=2759879033 WS=128
   31   0.000761   172.22.0.2 → 172.22.0.1   TCP 66 57098 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879033 TSecr=4076215672
   32   0.000769   172.22.0.2 → 172.22.0.1   TCP 66 57088 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879033 TSecr=4076215672
   33   0.000900   172.22.0.2 → 172.22.0.1   TCP 74 57112 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879033 TSecr=0 WS=128
   34   0.000901   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [RST, ACK] Seq=129 Ack=207 Win=64128 Len=0 TSval=2759879033 TSecr=4076215672
   35   0.000912   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57112 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215672 TSecr=2759879033 WS=128
   36   0.000924   172.22.0.2 → 172.22.0.1   TCP 66 57112 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759879033 TSecr=4076215672
   37   0.000956   172.22.0.2 → 172.22.0.1   HTTP 194 GET / HTTP/1.1 
   38   0.000965   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57072 [ACK] Seq=1 Ack=129 Win=65152 Len=0 TSval=4076215672 TSecr=2759879033
   39   0.001006   172.22.0.2 → 172.22.0.1   TCP 74 57126 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759879033 TSecr=0 WS=128
   40   0.001016   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57126 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076215672 TSecr=2759879033 WS=128
… 2360 more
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
  participant A as Attacker
  participant V as Victim
  loop 300 connections in about 1 s
    A->>V: GET / (Firefox 36-46 User-Agent, Accept */*)
    V-->>A: 200
  end
```

Real capture. Rules 1091050 and 1091051 fire.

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
  {"filter": "http.request.method == \"GET\"", "min": 300, "claim": "300 LOIC requests"},
  {"filter": "http.user_agent matches \"^Mozilla/5\\\\.0 \\\\(Windows NT [0-9.]+; (WOW64; )?rv:[0-9]+\\\\.0\\\\) Gecko/20100101 Firefox/[0-9]+\\\\.0$\"", "min": 300, "claim": "random Firefox 36-46 User-Agent (Functions.RandomUserAgent)"},
  {"filter": "http.request && http.accept == \"*/*\" && !http.accept_language && !http.connection", "min": 300, "claim": "Host, User-Agent, Accept: */* and nothing else"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 80", "window": 1, "min": 51, "claim": ">50 SYN to port 80 in 1 s (rule 1091051 threshold)"},
  {"filter": "http.request", "window": 1, "min": 21, "claim": ">20 LOIC requests in 1 s (rule 1091050 threshold)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.srcport", "min": 300, "claim": "one request per new TCP connection"},
  {"filter": "http.response", "min": 1, "endpoints": 1}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2400 frames (1..20000)
- PASS 'http.request.method == "GET"' matches 300 frame(s), expected 300..∞ [claim: 300 LOIC requests]
- PASS 'http.user_agent matches "^Mozilla/5\\.0 \\(Windows NT [0-9.]+; (WOW64; )?rv:[0-9]+\\.0\\) Gecko/20100101 Firefox/[0-9]+\\.0$"' matches 300 frame(s), expected 300..∞ [claim: random Firefox 36-46 User-Agent (Functions.RandomUserAgent)]
- PASS 'http.request && http.accept == "*/*" && !http.accept_language && !http.connection' matches 300 frame(s), expected 300..∞ [claim: Host, User-Agent, Accept: */* and nothing else]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 80' matches 300 frame(s), at most 300 in any 1 s window, expected 51..∞ in 1 s [claim: >50 SYN to port 80 in 1 s (rule 1091051 threshold)]
- PASS 'http.request' matches 300 frame(s), at most 300 in any 1 s window, expected 21..∞ in 1 s [claim: >20 LOIC requests in 1 s (rule 1091050 threshold)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 300 frame(s) with 300 distinct tcp.srcport value(s), expected 300..∞ [claim: one request per new TCP connection]
- PASS 'http.response' matches 300 frame(s), expected 1..∞; 1 distinct source(s), expected >= 1

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on a rate (detection_filter), so real TCP handshakes and real timing are needed
- **Server/client:** victim nginx:1.27-alpine (small static reply); generator python:3.12-slim running loic_http.py (stdlib)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic_http.py victim attack` |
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

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091050.loic_http_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
