# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:31:32Z; regenerate with: cyberlab doc <lab> benign.pcap -->

5 page loads (1 page + 12 assets over 6 parallel connections, port 80 only) and 40 UDP queries to port 53 from changing source ports; rules 265 and 266 stay silent (one destination port per protocol).

| | |
|---|---|
| Mission | real nmap port scans (SYN, connect, UDP, version) of one web server, and normal page loads plus UDP queries to the same server, for MMT rules 265 and 266 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `265.port_scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:25:28Z |
| Frames | 469 (ether, pcap) |
| Duration | 8.946733 seconds (first packet 2026-12-02 20:25:14.366323 UTC) |
| Size | 73350 bytes |
| SHA-256 | `7e803d48e0042817949ce9bb360ace017fcac010e251328b3978bb572c3a2c8e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "285 frames" --> n1
  n1 -- "184 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `ca:d2:46:be:22:0a` | `generator` (built from `generator-image/`) | 285 | 184 | Docker, while the lab ran |
| Server | `172.22.0.1` | `ae:98:a1:0b:5c:32` | `victim` (`nginx:1.27-alpine`) | 184 | 285 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (a scan exploits nothing) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap reference guide, Port Scanning Techniques (https://nmap.org/book/man-port-scanning-techniques.html) -sS, -sT, -sU, -sV with -T4 → the lab runs the real nmap binary with those options against the victim

## What it contains

- **Protocol:** TCP (ports 1-1000 and nmap's top 100), UDP (nmap's top 25 UDP ports), HTTP on TCP 80 for the version scan and the benign page loads
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 265 and 266, probe_attrs.sh on tcp.flags tcp.dest_port udp.dest_port
- **Mission scope:** TCP and UDP port scanning by nmap against an nginx victim, for mmt-security scan rules (issue #91, T1046)
- **Requested:** 2026-12-02: issue #91 T1046 scan rules 265/266 need nmap traces → attack.pcap, benign.pcap

### Exchange

30 of 469 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 39702 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.001 s TCP 39704 → 80 [SYN]
  p0->>p1: [16] 0.002 s TCP 39706 → 80 [SYN]
  p0->>p1: [19] 0.002 s HTTP GET /static/0.css HTTP/1.1
  p1-->>p0: [21] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [22] 0.002 s HTTP GET /static/1.css HTTP/1.1
  p1-->>p0: [25] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [27] 0.002 s TCP 39708 → 80 [SYN]
  p0->>p1: [30] 0.002 s HTTP GET /static/7.css HTTP/1.1
  p1-->>p0: [31] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [32] 0.003 s HTTP GET /static/2.css HTTP/1.1
  p0->>p1: [33] 0.003 s HTTP GET /static/6.css HTTP/1.1
  p1-->>p0: [35] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p1-->>p0: [36] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [39] 0.003 s TCP 39722 → 80 [SYN]
  p0->>p1: [44] 0.003 s TCP 39728 → 80 [SYN]
  p0->>p1: [48] 0.003 s TCP 39736 → 80 [SYN]
  p0->>p1: [53] 0.003 s HTTP GET /static/3.css HTTP/1.1
  p1-->>p0: [55] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [57] 0.003 s HTTP GET /static/8.css HTTP/1.1
  p0->>p1: [58] 0.003 s HTTP GET /static/5.css HTTP/1.1
  p1-->>p0: [60] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [61] 0.003 s HTTP GET /static/4.css HTTP/1.1
  p1-->>p0: [63] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [65] 0.004 s HTTP GET /static/9.css HTTP/1.1
  p1-->>p0: [66] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p1-->>p0: [70] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  Note over p0,p1: 439 more frame(s) not drawn, 250 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5"]
  y-axis "frames"
  bar [84, 0, 84, 0, 84, 0, 84, 0, 84, 0, 10, 6, 6, 5, 6, 5, 6, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 290
  "HTTP" : 130
  "DNS" : 40
  "ICMP" : 9
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:469 bytes:65822
  ip                                     frames:469 bytes:65822
    tcp                                  frames:420 bytes:61895
      http                               frames:130 bytes:41005
        data-text-lines                  frames:65 bytes:25845
          tcp.segments                   frames:5 bytes:3405
    udp                                  frames:40 bytes:3000
      dns                                frames:40 bytes:3000
    icmp                                 frames:9 bytes:927
      dns                                frames:9 bytes:927
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               184 35 kB         285 30 kB         469 65 kB         0.000000000         8.9467
```

Packets (first 40 of 469) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 39702 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760159764 TSecr=0 WS=128
    2   0.000023   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39702 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076496403 TSecr=2760159764 WS=128
    3   0.000043   172.22.0.2 → 172.22.0.1   TCP 66 39702 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760159764 TSecr=4076496403
    4   0.000112   172.22.0.2 → 172.22.0.1   HTTP 222 GET / HTTP/1.1 
    5   0.000120   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39702 [ACK] Seq=1 Ack=157 Win=65024 Len=0 TSval=4076496404 TSecr=2760159765
    6   0.000272   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000290   172.22.0.2 → 172.22.0.1   TCP 66 39702 → 80 [ACK] Seq=157 Ack=239 Win=64128 Len=0 TSval=2760159765 TSecr=4076496404
    8   0.000315   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000324   172.22.0.2 → 172.22.0.1   TCP 66 39702 → 80 [ACK] Seq=157 Ack=854 Win=63616 Len=0 TSval=2760159765 TSecr=4076496404
   10   0.000609   172.22.0.2 → 172.22.0.1   TCP 66 39702 → 80 [FIN, ACK] Seq=157 Ack=854 Win=63616 Len=0 TSval=2760159765 TSecr=4076496404
   11   0.000639   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39702 [FIN, ACK] Seq=854 Ack=158 Win=65024 Len=0 TSval=4076496404 TSecr=2760159765
   12   0.000658   172.22.0.2 → 172.22.0.1   TCP 66 39702 → 80 [ACK] Seq=158 Ack=855 Win=63616 Len=0 TSval=2760159765 TSecr=4076496404
   13   0.001278   172.22.0.2 → 172.22.0.1   TCP 74 39704 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760159766 TSecr=0 WS=128
   14   0.001294   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39704 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076496405 TSecr=2760159766 WS=128
   15   0.001316   172.22.0.2 → 172.22.0.1   TCP 66 39704 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760159766 TSecr=4076496405
   16   0.001523   172.22.0.2 → 172.22.0.1   TCP 74 39706 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760159766 TSecr=0 WS=128
   17   0.001536   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39706 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076496405 TSecr=2760159766 WS=128
   18   0.001548   172.22.0.2 → 172.22.0.1   TCP 66 39706 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760159766 TSecr=4076496405
   19   0.001654   172.22.0.2 → 172.22.0.1   HTTP 234 GET /static/0.css HTTP/1.1 
   20   0.001667   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39704 [ACK] Seq=1 Ack=169 Win=65024 Len=0 TSval=4076496405 TSecr=2760159766
   21   0.001756   172.22.0.1 → 172.22.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   22   0.001758   172.22.0.2 → 172.22.0.1   HTTP 234 GET /static/1.css HTTP/1.1 
   23   0.001764   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39706 [ACK] Seq=1 Ack=169 Win=65024 Len=0 TSval=4076496405 TSecr=2760159766
   24   0.001774   172.22.0.2 → 172.22.0.1   TCP 66 39704 → 80 [ACK] Seq=169 Ack=309 Win=64128 Len=0 TSval=2760159766 TSecr=4076496405
   25   0.001834   172.22.0.1 → 172.22.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   26   0.001846   172.22.0.2 → 172.22.0.1   TCP 66 39706 → 80 [ACK] Seq=169 Ack=309 Win=64128 Len=0 TSval=2760159766 TSecr=4076496405
   27   0.002012   172.22.0.2 → 172.22.0.1   TCP 74 39708 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760159766 TSecr=0 WS=128
   28   0.002030   172.22.0.1 → 172.22.0.2   TCP 74 80 → 39708 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076496405 TSecr=2760159766 WS=128
   29   0.002046   172.22.0.2 → 172.22.0.1   TCP 66 39708 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760159766 TSecr=4076496405
   30   0.002417   172.22.0.2 → 172.22.0.1   HTTP 234 GET /static/7.css HTTP/1.1 
   31   0.002559   172.22.0.1 → 172.22.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   32   0.002572   172.22.0.2 → 172.22.0.1   HTTP 234 GET /static/2.css HTTP/1.1 
   33   0.002573   172.22.0.2 → 172.22.0.1   HTTP 234 GET /static/6.css HTTP/1.1 
   34   0.002583   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39708 [ACK] Seq=1 Ack=169 Win=65024 Len=0 TSval=4076496406 TSecr=2760159767
   35   0.002614   172.22.0.1 → 172.22.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   36   0.002683   172.22.0.1 → 172.22.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   37   0.002702   172.22.0.2 → 172.22.0.1   TCP 66 39708 → 80 [ACK] Seq=169 Ack=309 Win=64128 Len=0 TSval=2760159767 TSecr=4076496406
   38   0.002768   172.22.0.2 → 172.22.0.1   TCP 66 39704 → 80 [FIN, ACK] Seq=337 Ack=617 Win=64128 Len=0 TSval=2760159767 TSecr=4076496406
   39   0.002784   172.22.0.2 → 172.22.0.1   TCP 74 39722 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760159767 TSecr=0 WS=128
   40   0.002788   172.22.0.1 → 172.22.0.2   TCP 66 80 → 39704 [FIN, ACK] Seq=617 Ack=338 Win=64896 Len=0 TSval=4076496406 TSecr=2760159767
… 429 more
```

</details>

## Mechanism: TCP and UDP port scanning with nmap (T1046)

**Who is who:** the attacker is the lab's `generator` service, running nmap 7.95; the victim is the `victim` service, nginx 1.27 with TCP port 80 open and every other port closed. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap)
  participant V as Victim (nginx)
  loop SYN scan, ports 1-1000
    A->>V: SYN to port N
    alt port closed
      V->>A: RST ACK
    else port 80 open
      V->>A: SYN ACK
      A->>V: RST
    end
  end
  loop connect scan, top 100 ports
    A->>V: kernel SYN with options, then RST or full handshake
  end
  loop UDP scan, top 25 ports
    A->>V: UDP probe to port N
    V-->>A: ICMP port unreachable (rate limited by the victim kernel)
  end
  A->>V: version scan, HTTP probes to port 80
```

A port scan sends one probe to each of many ports of one host and reads the answer: SYN-ACK means open, RST means closed, an ICMP port unreachable means a closed UDP port. What a detector keys on: one source touching many **different** destination ports of one host within a few seconds. Normal clients talk to one or a few service ports of a server. Rule 265 counts distinct TCP destination ports of probe segments (SYN-only, FIN-only, FIN+PSH+URG) per source and host in 5 s; rule 266 counts distinct UDP destination ports in 5 s. This lab runs the real nmap binary with the options the nmap reference guide documents; no change from the documented method except the port lists, which are kept short so the capture stays under 1 MB.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 5 page loads, 1 s apart
    C->>S: GET page, then 12 assets over 6 parallel connections to port 80
  end
  loop 40 queries, 100 ms apart
    C->>S: UDP query to port 53 from a new source port
    S-->>C: ICMP port unreachable
  end
```

Expected verdicts: rules 265 and 266 stay silent, because every TCP connection and every UDP datagram goes to one destination port. Real capture.

### References

- [Nmap reference guide: Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html) — what -sS, -sT, -sU and -sV send
- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the technique
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html) — the attack pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 60},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "max": 1, "claim": "TCP to one destination port only"},
  {"filter": "udp && !icmp", "distinct": "udp.dstport", "max": 1, "claim": "UDP to one destination port only"},
  {"filter": "udp && !icmp", "min": 40, "claim": "40 UDP queries"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 469 frames (1..10000)
- PASS 'http.request' matches 65 frame(s), expected 60..∞
- PASS 'http' matches 130 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 35 frame(s) with 1 distinct tcp.dstport value(s), expected 0..1 [claim: TCP to one destination port only]
- PASS 'udp && !icmp' matches 40 frame(s) with 1 distinct udp.dstport value(s), expected 0..1 [claim: UDP to one destination port only]
- PASS 'udp && !icmp' matches 40 frame(s), expected 40..∞ [claim: 40 UDP queries]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules count distinct ports in a time window, so they need nmap's real timing and the victim's real RST/ICMP answers
- **Server/client:** nginx:1.27-alpine victim; alpine:3.20 + apk nmap (7.95) and python3 generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-265-port-scan-generator:latest` | `sha256:4721dd02c19e` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign.py`](../benign.py) | `4eff72e19ed3a298…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `cdb0530a8bf52aa5…` | same |
| [`gen.sh`](../gen.sh) | `9235d3479f36c261…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `de7b7284c9249cfa…` | same |

Generator output (last 6 lines of [`benign.generator.log`](benign.generator.log)):

```text
page load 1 ok
page load 2 ok
page load 3 ok
page load 4 ok
page load 5 ok
udp queries 40 sent
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`265.port_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
