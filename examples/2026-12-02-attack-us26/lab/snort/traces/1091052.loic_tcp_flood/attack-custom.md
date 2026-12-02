# attack-custom.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:21Z; regenerate with: cyberlab doc <lab> attack-custom.pcap -->

The same flood with a custom message "Anonymous was here" plus 6 random letters; rule 1091052 stays silent (message changed); rule 1091053 fires.

| | |
|---|---|
| Mission | Produce LOIC TCP-flood traces (default and custom message) and a benign HTTP trace against one nginx web server |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) |
| Lab | `1091052.loic_tcp_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:24:43Z |
| Frames | 2320 (ether, pcap) |
| Duration | 0.168871 seconds (first packet 2026-12-02 20:24:37.765797 UTC) |
| Size | 229514 bytes |
| SHA-256 | `89a4382015c7a962b27a890f005a6e2a21772762c50ef119f1f709954dc0db22` |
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
| Attacker | `172.22.0.2` | `4e:47:1b:25:fe:f4` | `generator` (`python:3.12-slim`) | 1540 | 780 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `a6:11:d9:b4:73:6d` | `victim` (`nginx:1.27-alpine`) | 780 | 1540 | Docker, while the lab ran |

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
  p0->>p1: [1] 0.000 s TCP 49250 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 49250 → 80 [PSH, ACK]
  p0->>p1: [6] 0.000 s TCP 49266 → 80 [SYN]
  p1-->>p0: [9] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [12] 0.000 s TCP 49266 → 80 [PSH, ACK]
  p0->>p1: [14] 0.000 s TCP 49280 → 80 [SYN]
  p1-->>p0: [16] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [20] 0.001 s TCP 49284 → 80 [SYN]
  p0->>p1: [22] 0.001 s TCP 49280 → 80 [PSH, ACK]
  p0->>p1: [25] 0.001 s TCP 49284 → 80 [PSH, ACK]
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [30] 0.001 s TCP 49290 → 80 [SYN]
  p0->>p1: [33] 0.001 s TCP 49290 → 80 [PSH, ACK]
  p1-->>p0: [35] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [38] 0.001 s TCP 49298 → 80 [SYN]
  p1-->>p0: [39] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [44] 0.001 s TCP 49298 → 80 [PSH, ACK]
  p1-->>p0: [46] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [49] 0.001 s TCP 49308 → 80 [SYN]
  p0->>p1: [52] 0.001 s TCP 49250 → 80 [PSH, ACK]
  p0->>p1: [53] 0.001 s TCP 49308 → 80 [PSH, ACK]
  p0->>p1: [55] 0.001 s TCP 49318 → 80 [SYN]
  p1-->>p0: [58] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [61] 0.001 s TCP 49318 → 80 [PSH, ACK]
  p0->>p1: [62] 0.001 s TCP 49266 → 80 [PSH, ACK]
  p1-->>p0: [64] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [67] 0.002 s TCP 49320 → 80 [SYN]
  p0->>p1: [70] 0.002 s TCP 49320 → 80 [PSH, ACK]
  p0->>p1: [72] 0.002 s TCP 49328 → 80 [SYN]
  p1-->>p0: [74] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  Note over p0,p1: 2290 more frame(s) not drawn, 790 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.01 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.01", "0.02", "0.03", "0.04", "0.05", "0.06", "0.07", "0.08", "0.09", "0.1", "0.11", "0.12", "0.13", "0.14", "0.15", "0.16"]
  y-axis "frames"
  bar [195, 138, 137, 133, 138, 132, 137, 135, 138, 138, 136, 136, 143, 134, 136, 134, 80]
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
eth                                      frames:2320 bytes:192370
  ip                                     frames:2320 bytes:192370
    tcp                                  frames:2320 bytes:192370
      http                               frames:10 bytes:3750
        data-text-lines                  frames:10 bytes:3750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               780 54 kB        1540 137 kB       2320 192 kB        0.000000000         0.1689
```

Packets (first 40 of 2320) (`tshark -n -r attack-custom.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 49250 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123164 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49250 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459803 TSecr=2760123164 WS=128
    3   0.000031   172.22.0.2 → 172.22.0.1   TCP 66 49250 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760123164 TSecr=4076459803
    4   0.000078   172.22.0.2 → 172.22.0.1   TCP 90 49250 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=24 TSval=2760123164 TSecr=4076459803 [TCP segment of a reassembled PDU]
    5   0.000085   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49250 [ACK] Seq=1 Ack=25 Win=65152 Len=0 TSval=4076459803 TSecr=2760123164
    6   0.000183   172.22.0.2 → 172.22.0.1   TCP 74 49266 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123164 TSecr=0 WS=128
    7   0.000201   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49266 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459803 TSecr=2760123164 WS=128
    8   0.000219   172.22.0.2 → 172.22.0.1   TCP 66 49266 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760123164 TSecr=4076459803
    9   0.000217   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   10   0.000240   172.22.0.2 → 172.22.0.1   TCP 66 49250 → 80 [ACK] Seq=25 Ack=310 Win=64128 Len=0 TSval=2760123164 TSecr=4076459803
   11   0.000253   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49250 [FIN, ACK] Seq=310 Ack=25 Win=65152 Len=0 TSval=4076459803 TSecr=2760123164
   12   0.000266   172.22.0.2 → 172.22.0.1   TCP 90 49266 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=24 TSval=2760123164 TSecr=4076459803 [TCP segment of a reassembled PDU]
   13   0.000274   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49266 [ACK] Seq=1 Ack=25 Win=65152 Len=0 TSval=4076459803 TSecr=2760123164
   14   0.000326   172.22.0.2 → 172.22.0.1   TCP 74 49280 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123164 TSecr=0 WS=128
   15   0.000338   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49280 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459803 TSecr=2760123164 WS=128
   16   0.000341   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   17   0.000352   172.22.0.2 → 172.22.0.1   TCP 66 49280 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760123164 TSecr=4076459803
   18   0.000357   172.22.0.2 → 172.22.0.1   TCP 66 49266 → 80 [ACK] Seq=25 Ack=310 Win=64128 Len=0 TSval=2760123164 TSecr=4076459803
   19   0.000369   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49266 [FIN, ACK] Seq=310 Ack=25 Win=65152 Len=0 TSval=4076459803 TSecr=2760123164
   20   0.000550   172.22.0.2 → 172.22.0.1   TCP 74 49284 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123164 TSecr=0 WS=128
   21   0.000564   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49284 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459803 TSecr=2760123164 WS=128
   22   0.000572   172.22.0.2 → 172.22.0.1   TCP 90 49280 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=24 TSval=2760123164 TSecr=4076459803 [TCP segment of a reassembled PDU]
   23   0.000578   172.22.0.2 → 172.22.0.1   TCP 66 49284 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760123164 TSecr=4076459803
   24   0.000580   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49280 [ACK] Seq=1 Ack=25 Win=65152 Len=0 TSval=4076459803 TSecr=2760123164
   25   0.000634   172.22.0.2 → 172.22.0.1   TCP 90 49284 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=24 TSval=2760123165 TSecr=4076459803 [TCP segment of a reassembled PDU]
   26   0.000639   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49284 [ACK] Seq=1 Ack=25 Win=65152 Len=0 TSval=4076459804 TSecr=2760123165
   27   0.000640   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   28   0.000651   172.22.0.2 → 172.22.0.1   TCP 66 49280 → 80 [ACK] Seq=25 Ack=310 Win=64128 Len=0 TSval=2760123165 TSecr=4076459804
   29   0.000659   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49280 [FIN, ACK] Seq=310 Ack=25 Win=65152 Len=0 TSval=4076459804 TSecr=2760123165
   30   0.000705   172.22.0.2 → 172.22.0.1   TCP 74 49290 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123165 TSecr=0 WS=128
   31   0.000718   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49290 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459804 TSecr=2760123165 WS=128
   32   0.000731   172.22.0.2 → 172.22.0.1   TCP 66 49290 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760123165 TSecr=4076459804
   33   0.000868   172.22.0.2 → 172.22.0.1   TCP 90 49290 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=24 TSval=2760123165 TSecr=4076459804 [TCP segment of a reassembled PDU]
   34   0.000879   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49290 [ACK] Seq=1 Ack=25 Win=65152 Len=0 TSval=4076459804 TSecr=2760123165
   35   0.000881   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   36   0.000896   172.22.0.2 → 172.22.0.1   TCP 66 49284 → 80 [ACK] Seq=25 Ack=310 Win=64128 Len=0 TSval=2760123165 TSecr=4076459804
   37   0.000907   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49284 [FIN, ACK] Seq=310 Ack=25 Win=65152 Len=0 TSval=4076459804 TSecr=2760123165
   38   0.000945   172.22.0.2 → 172.22.0.1   TCP 74 49298 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760123165 TSecr=0 WS=128
   39   0.000952   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   40   0.000956   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49298 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076459804 TSecr=2760123165 WS=128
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
    A->>V: custom message + 6 random letters
  end
```

Real capture. Rule 1091053 fires, rule 1091052 stays silent (message changed).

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
  {"filter": "tcp.dstport == 80 && tcp.payload contains \"Anonymous was here\"", "min": 1000, "claim": "custom message with random suffix"},
  {"filter": "tcp.payload contains \"U dun goofed\"", "max": 0, "claim": "default message absent"},
  {"filter": "tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64", "window": 1, "min": 201, "claim": ">200 small data segments in 1 s"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2320 frames (1..20000)
- PASS 'tcp.dstport == 80 && tcp.payload contains "Anonymous was here"' matches 1500 frame(s), expected 1000..∞ [claim: custom message with random suffix]
- PASS 'tcp.payload contains "U dun goofed"' matches 0 frame(s), expected 0..0 [claim: default message absent]
- PASS 'tcp.dstport == 80 && tcp.len > 0 && tcp.len < 64' matches 1500 frame(s), at most 1500 in any 1 s window, expected 201..∞ in 1 s [claim: >200 small data segments in 1 s]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-custom"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-custom.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-custom.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on a rate (detection_filter) and on segment sizes, so real TCP segmentation and timing are needed
- **Server/client:** victim nginx:1.27-alpine; generator python:3.12-slim running loic_tcp.py (stdlib)
- **Command:** `cyberlab run <lab> attack-custom`
- **Environment:** `MODE=attack-custom`, `PCAP=attack-custom`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-custom.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/loic_tcp.py victim attack-custom` |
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

Generator output (last 1 lines of [`attack-custom.generator.log`](attack-custom.generator.log)):

```text
done attack-custom
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091052.loic_tcp_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-custom` with the copy as `<lab-dir>`. It regenerates `out/attack-custom.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
