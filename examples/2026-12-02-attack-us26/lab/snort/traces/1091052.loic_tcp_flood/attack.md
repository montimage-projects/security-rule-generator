# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:21Z; regenerate with: cyberlab doc <lab> attack.pcap -->

10 connections x 150 sends of the default message "U dun goofed", >200 data segments in 1 s from one source; rule 1091052 (default message on >3 connections in 5 s by_src) fires; rule 1091053 (first data of >5 connections to a web port is not HTTP, 10 s by_src) fires.

| | |
|---|---|
| Mission | Produce LOIC TCP-flood traces (default and custom message) and a benign HTTP trace against one nginx web server |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) |
| Lab | `1091052.loic_tcp_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:24:29Z |
| Frames | 2320 (ether, pcap) |
| Duration | 0.165485 seconds (first packet 2026-12-02 20:24:24.825080 UTC) |
| Size | 211514 bytes |
| SHA-256 | `059e75336bb5ee8ef2ba2d95018a18c9e28f8b8676d08d43555d1758e2719565` |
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
  n0 -- "1540 frames" --> n1
  n1 -- "780 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `be:b1:06:59:9c:35` | `generator` (`python:3.12-slim`) | 1540 | 780 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ae:c6:82:3d:4e:eb` | `victim` (`nginx:1.27-alpine`) | 780 | 1540 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1498.001 TCP variant → attack.pcap, attack-custom.pcap, benign.pcap

### Exchange

30 of 2320 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 44296 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 44304 → 80 [SYN]
  p0->>p1: [5] 0.000 s TCP 44312 → 80 [SYN]
  p0->>p1: [10] 0.000 s TCP 44304 → 80 [PSH, ACK]
  p0->>p1: [12] 0.000 s TCP 44318 → 80 [SYN]
  p0->>p1: [13] 0.000 s TCP 44312 → 80 [PSH, ACK]
  p1-->>p0: [16] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [20] 0.000 s TCP 44296 → 80 [PSH, ACK]
  p0->>p1: [22] 0.000 s TCP 44318 → 80 [PSH, ACK]
  p1-->>p0: [23] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [27] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [30] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [33] 0.000 s TCP 44326 → 80 [SYN]
  p0->>p1: [36] 0.001 s TCP 44326 → 80 [PSH, ACK]
  p1-->>p0: [38] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [41] 0.001 s TCP 44330 → 80 [SYN]
  p0->>p1: [44] 0.001 s TCP 44340 → 80 [SYN]
  p0->>p1: [46] 0.001 s TCP 44330 → 80 [PSH, ACK]
  p0->>p1: [49] 0.001 s TCP 44340 → 80 [PSH, ACK]
  p1-->>p0: [51] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [54] 0.001 s TCP 44354 → 80 [SYN]
  p0->>p1: [57] 0.001 s TCP 44354 → 80 [PSH, ACK]
  p1-->>p0: [59] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [62] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [65] 0.001 s TCP 44366 → 80 [SYN]
  p0->>p1: [68] 0.001 s TCP 44366 → 80 [PSH, ACK]
  p0->>p1: [70] 0.001 s TCP 44368 → 80 [SYN]
  p1-->>p0: [73] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [74] 0.001 s TCP 44368 → 80 [PSH, ACK]
  p1-->>p0: [78] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  Note over p0,p1: 2290 more frame(s) not drawn, 790 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.01 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.01", "0.02", "0.03", "0.04", "0.05", "0.06", "0.07", "0.08", "0.09", "0.1", "0.11", "0.12", "0.13", "0.14", "0.15", "0.16"]
  y-axis "frames"
  bar [201, 137, 140, 138, 132, 138, 132, 142, 146, 132, 138, 139, 139, 137, 142, 141, 46]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2310
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2320 bytes:174370
  ip                                     frames:2320 bytes:174370
    tcp                                  frames:2320 bytes:174370
      http                               frames:10 bytes:3750
        data-text-lines                  frames:10 bytes:3750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               780 54 kB        1540 119 kB       2320 174 kB        0.000000000         0.1655
```

Packets (first 40 of 2320) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 44296 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760110223 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44296 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076446862 TSecr=2760110223 WS=128
    3   0.000043   172.22.0.2 → 172.22.0.1   TCP 66 44296 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760110223 TSecr=4076446862
    4   0.000096   172.22.0.2 → 172.22.0.1   TCP 74 44304 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760110223 TSecr=0 WS=128
    5   0.000100   172.22.0.2 → 172.22.0.1   TCP 74 44312 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760110223 TSecr=0 WS=128
    6   0.000109   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44312 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076446862 TSecr=2760110223 WS=128
    7   0.000110   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44304 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076446862 TSecr=2760110223 WS=128
    8   0.000123   172.22.0.2 → 172.22.0.1   TCP 66 44312 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760110223 TSecr=4076446862
    9   0.000127   172.22.0.2 → 172.22.0.1   TCP 66 44304 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760110223 TSecr=4076446862
   10   0.000177   172.22.0.2 → 172.22.0.1   TCP 78 44304 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760110223 TSecr=4076446862 [TCP segment of a reassembled PDU]
   11   0.000187   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44304 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076446862 TSecr=2760110223
   12   0.000215   172.22.0.2 → 172.22.0.1   TCP 74 44318 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760110223 TSecr=0 WS=128
   13   0.000239   172.22.0.2 → 172.22.0.1   TCP 78 44312 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760110223 TSecr=4076446862 [TCP segment of a reassembled PDU]
   14   0.000240   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44318 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076446862 TSecr=2760110223 WS=128
   15   0.000252   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44312 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076446862 TSecr=2760110223
   16   0.000252   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   17   0.000265   172.22.0.2 → 172.22.0.1   TCP 66 44318 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760110223 TSecr=4076446862
   18   0.000270   172.22.0.2 → 172.22.0.1   TCP 66 44304 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760110223 TSecr=4076446862
   19   0.000285   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44304 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076446862 TSecr=2760110223
   20   0.000297   172.22.0.2 → 172.22.0.1   TCP 78 44296 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760110223 TSecr=4076446862 [TCP segment of a reassembled PDU]
   21   0.000303   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44296 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076446862 TSecr=2760110223
   22   0.000307   172.22.0.2 → 172.22.0.1   TCP 78 44318 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760110223 TSecr=4076446862 [TCP segment of a reassembled PDU]
   23   0.000309   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   24   0.000315   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44318 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076446862 TSecr=2760110223
   25   0.000325   172.22.0.2 → 172.22.0.1   TCP 66 44312 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760110223 TSecr=4076446862
   26   0.000343   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44312 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076446863 TSecr=2760110223
   27   0.000345   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   28   0.000355   172.22.0.2 → 172.22.0.1   TCP 66 44296 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760110224 TSecr=4076446863
   29   0.000367   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44296 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076446863 TSecr=2760110224
   30   0.000384   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   31   0.000401   172.22.0.2 → 172.22.0.1   TCP 66 44318 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760110224 TSecr=4076446863
   32   0.000418   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44318 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076446863 TSecr=2760110224
   33   0.000423   172.22.0.2 → 172.22.0.1   TCP 74 44326 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760110224 TSecr=0 WS=128
   34   0.000434   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44326 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076446863 TSecr=2760110224 WS=128
   35   0.000447   172.22.0.2 → 172.22.0.1   TCP 66 44326 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760110224 TSecr=4076446863
   36   0.000541   172.22.0.2 → 172.22.0.1   TCP 78 44326 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760110224 TSecr=4076446863 [TCP segment of a reassembled PDU]
   37   0.000549   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44326 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076446863 TSecr=2760110224
   38   0.000595   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   39   0.000609   172.22.0.2 → 172.22.0.1   TCP 66 44326 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760110224 TSecr=4076446863
   40   0.000619   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44326 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076446863 TSecr=2760110224
… 2280 more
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
  participant A as Attacker
  participant V as Victim
  loop 10 connections x 150 sends
    A->>V: U dun goofed
  end
```

Real capture. Rules 1091052 and 1091053 fire.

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
  {"filter": "tcp.dstport == 80 && tcp.payload contains \"U dun goofed\"", "min": 1000, "claim": "the default LOIC message, many sends"},
  {"filter": "tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64", "window": 1, "min": 201, "claim": ">200 small data segments in 1 s (rule 1091053 threshold)"},
  {"filter": "tcp.dstport == 80 && tcp.payload contains \"U dun goofed\"", "window": 1, "min": 11, "claim": ">10 default-message segments in 1 s (rule 1091052 threshold)"},
  {"filter": "http.request", "max": 0, "claim": "no HTTP request: the payload is not HTTP"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 10, "claim": "10 worker connections"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2320 frames (1..20000)
- PASS 'tcp.dstport == 80 && tcp.payload contains "U dun goofed"' matches 1500 frame(s), expected 1000..∞ [claim: the default LOIC message, many sends]
- PASS 'tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64' matches 1500 frame(s), at most 1500 in any 1 s window, expected 201..∞ in 1 s [claim: >200 small data segments in 1 s (rule 1091053 threshold)]
- PASS 'tcp.dstport == 80 && tcp.payload contains "U dun goofed"' matches 1500 frame(s), at most 1500 in any 1 s window, expected 11..∞ in 1 s [claim: >10 default-message segments in 1 s (rule 1091052 threshold)]
- PASS 'http.request' matches 0 frame(s), expected 0..0 [claim: no HTTP request: the payload is not HTTP]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 10 frame(s), expected 10..∞ [claim: 10 worker connections]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on a rate (detection_filter) and on segment sizes, so real TCP segmentation and timing are needed
- **Server/client:** victim nginx:1.27-alpine; generator python:3.12-slim running loic_tcp.py (stdlib)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic_tcp.py victim attack` |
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

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091052.loic_tcp_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
