# attack-connect.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:17:20Z; regenerate with: cyberlab doc <lab> attack-connect.pcap -->

Nmap -sT of ports 1-1024: kernel SYNs, 1000+ RST/ACK; rule 1092001 stays silent; rule 1092002 fires.

| | |
|---|---|
| Mission | Traces of nmap network service discovery (raw SYN scan and connect scan) against one server, plus ordinary HTTP clients, for Suricata rules 1092001 and 1092002 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `t1046-scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:17:19Z |
| Frames | 2050 (ether, pcap) |
| Duration | 0.011425 seconds (first packet 2026-12-02 20:17:14.138962 UTC) |
| Size | 164048 bytes |
| SHA-256 | `d54e34517c240cc499df72273fa9e4c843a07eb66c37677dee1886fb92d8faf6` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "1026 frames" --> n1
  n1 -- "1024 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `6a:10:fc:c8:15:7c` | `generator` (built from `generator-image/`) | 1026 | 1024 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `c6:ab:81:09:ff:f2` | `victim` (`nginx:1.27-alpine`) | 1024 | 1026 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (https://attack.mitre.org/techniques/T1046/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (https://capec.mitre.org/data/definitions/300.html, mapped to T1046 in the MITRE CAPEC STIX bundle) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap source: tcpip.cc build_tcp_raw (window 1024 when none given), nmap.h TCP_SYN_PROBE_OPTIONS (MSS 1460 only) and scan_engine_raw.cc (SYN probes carry those options) → the lab runs the real nmap binary with -sS and -sT

## What it contains

- **Protocol:** TCP, ports 1-1024 and nmap top-1000; HTTP over TCP 80 for the benign client
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** TCP port scanning (nmap -sS / -sT) against an nginx server, for Suricata scan rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-connect.pcap, benign.pcap

### Exchange

30 of 2050 frames, in order (pure TCP ACKs left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 45656 → 587 [SYN]
  p1-->>p0: [2] 0.000 s TCP 587 → 45656 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 35064 → 995 [SYN]
  p1-->>p0: [4] 0.000 s TCP 995 → 35064 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 37496 → 113 [SYN]
  p1-->>p0: [6] 0.000 s TCP 113 → 37496 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 42428 → 139 [SYN]
  p1-->>p0: [8] 0.000 s TCP 139 → 42428 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 59338 → 111 [SYN]
  p1-->>p0: [10] 0.000 s TCP 111 → 59338 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 54242 → 110 [SYN]
  p1-->>p0: [12] 0.000 s TCP 110 → 54242 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 60600 → 143 [SYN]
  p1-->>p0: [14] 0.000 s TCP 143 → 60600 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 54458 → 21 [SYN]
  p1-->>p0: [16] 0.000 s TCP 21 → 54458 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 41976 → 554 [SYN]
  p1-->>p0: [18] 0.000 s TCP 554 → 41976 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 34990 → 443 [SYN]
  p1-->>p0: [20] 0.000 s TCP 443 → 34990 [RST, ACK]
  p0->>p1: [21] 0.000 s TCP 56292 → 25 [SYN]
  p1-->>p0: [22] 0.000 s TCP 25 → 56292 [RST, ACK]
  p0->>p1: [23] 0.000 s TCP 47490 → 993 [SYN]
  p1-->>p0: [24] 0.000 s TCP 993 → 47490 [RST, ACK]
  p0->>p1: [25] 0.000 s TCP 54084 → 53 [SYN]
  p1-->>p0: [26] 0.000 s TCP 53 → 54084 [RST, ACK]
  p0->>p1: [27] 0.000 s TCP 55512 → 445 [SYN]
  p1-->>p0: [28] 0.001 s TCP 445 → 55512 [RST, ACK]
  p0->>p1: [29] 0.001 s TCP 36520 → 80 [SYN]
  p1-->>p0: [30] 0.001 s TCP 80 → 36520 [SYN, ACK]
  Note over p0,p1: 2020 more frame(s) not drawn, 1 of them pure TCP ACKs
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011"]
  y-axis "frames"
  bar [101, 173, 182, 188, 198, 194, 190, 186, 187, 185, 188, 78]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2050
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2050 bytes:131224
  ip                                     frames:2050 bytes:131224
    tcp                                  frames:2050 bytes:131224
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1024 55 kB        1026 75 kB        2050 131 kB        0.000000000         0.0114
```

Packets (first 40 of 2050) (`tshark -n -r attack-connect.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 45656 → 587 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 54 587 → 45656 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000071   172.22.0.2 → 172.22.0.1   TCP 74 35064 → 995 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
    4   0.000077   172.22.0.1 → 172.22.0.2   TCP 54 995 → 35064 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000103   172.22.0.2 → 172.22.0.1   TCP 74 37496 → 113 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
    6   0.000109   172.22.0.1 → 172.22.0.2   TCP 54 113 → 37496 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000131   172.22.0.2 → 172.22.0.1   TCP 74 42428 → 139 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
    8   0.000136   172.22.0.1 → 172.22.0.2   TCP 54 139 → 42428 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000158   172.22.0.2 → 172.22.0.1   TCP 74 59338 → 111 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   10   0.000164   172.22.0.1 → 172.22.0.2   TCP 54 111 → 59338 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000186   172.22.0.2 → 172.22.0.1   TCP 74 54242 → 110 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   12   0.000191   172.22.0.1 → 172.22.0.2   TCP 54 110 → 54242 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000217   172.22.0.2 → 172.22.0.1   TCP 74 60600 → 143 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   14   0.000225   172.22.0.1 → 172.22.0.2   TCP 54 143 → 60600 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000246   172.22.0.2 → 172.22.0.1   TCP 74 54458 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   16   0.000252   172.22.0.1 → 172.22.0.2   TCP 54 21 → 54458 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000273   172.22.0.2 → 172.22.0.1   TCP 74 41976 → 554 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   18   0.000278   172.22.0.1 → 172.22.0.2   TCP 54 554 → 41976 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000300   172.22.0.2 → 172.22.0.1   TCP 74 34990 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   20   0.000305   172.22.0.1 → 172.22.0.2   TCP 54 443 → 34990 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000383   172.22.0.2 → 172.22.0.1   TCP 74 56292 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   22   0.000390   172.22.0.1 → 172.22.0.2   TCP 54 25 → 56292 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000413   172.22.0.2 → 172.22.0.1   TCP 74 47490 → 993 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   24   0.000418   172.22.0.1 → 172.22.0.2   TCP 54 993 → 47490 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25   0.000440   172.22.0.2 → 172.22.0.1   TCP 74 54084 → 53 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679537 TSecr=0 WS=128
   26   0.000446   172.22.0.1 → 172.22.0.2   TCP 54 53 → 54084 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.000499   172.22.0.2 → 172.22.0.1   TCP 74 55512 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   28   0.000543   172.22.0.1 → 172.22.0.2   TCP 54 445 → 55512 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.000563   172.22.0.2 → 172.22.0.1   TCP 74 36520 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   30   0.000570   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36520 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076016177 TSecr=2759679538 WS=128
   31   0.000577   172.22.0.2 → 172.22.0.1   TCP 66 36520 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759679538 TSecr=4076016177
   32   0.000591   172.22.0.2 → 172.22.0.1   TCP 74 45212 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   33   0.000594   172.22.0.1 → 172.22.0.2   TCP 54 23 → 45212 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000603   172.22.0.2 → 172.22.0.1   TCP 74 35260 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   35   0.000605   172.22.0.1 → 172.22.0.2   TCP 54 22 → 35260 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000614   172.22.0.2 → 172.22.0.1   TCP 74 39446 → 199 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   37   0.000616   172.22.0.1 → 172.22.0.2   TCP 54 199 → 39446 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000629   172.22.0.2 → 172.22.0.1   TCP 74 45468 → 256 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
   39   0.000631   172.22.0.1 → 172.22.0.2   TCP 54 256 → 45468 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000639   172.22.0.2 → 172.22.0.1   TCP 74 59854 → 135 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759679538 TSecr=0 WS=128
… 2010 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the scanner (nmap)
- victim: nginx web server, port 80 open, every other port closed

The scanner sends a TCP SYN to each port. An open port answers SYN/ACK, a closed port RST/ACK. With -sS nmap builds the SYN itself (raw socket): window 1024, a single MSS 1460 option. With -sT the kernel connects, so the SYN looks like any client SYN.

```mermaid
sequenceDiagram
  participant G as generator (nmap)
  participant V as victim (nginx)
  G->>V: SYN port p (x1000)
  V-->>G: RST/ACK (closed)
  V-->>G: SYN/ACK (port 80 open)
  G->>V: RST (-sS) or ACK then RST (-sT)
```

### In this trace

nmap -sT -Pn -n -T4 -p 1-1024.

```mermaid
flowchart LR
  N[nmap -sT] -->|kernel SYN x1024| V[victim]
  V -->|RST/ACK closed ports| N
```

### References

- T1046 Network Service Discovery: https://attack.mitre.org/techniques/T1046/
- CAPEC-300 Port Scanning: https://capec.mitre.org/data/definitions/300.html
- nmap tcpip.cc (default window 1024): https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc
- nmap nmap.h (TCP_SYN_PROBE_OPTIONS): https://raw.githubusercontent.com/nmap/nmap/master/nmap.h

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 1000, "claim": "ports 1-1024"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.hdr_len == 24", "max": 0, "claim": "kernel SYNs, not nmap raw probes"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "min": 1000, "claim": "RST/ACK from every closed port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2050 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1024 frame(s) with 1024 distinct tcp.dstport value(s), expected 1000..∞ [claim: ports 1-1024]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.hdr_len == 24' matches 0 frame(s), expected 0..0 [claim: kernel SYNs, not nmap raw probes]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 1024 frame(s), expected 1000..∞ [claim: RST/ACK from every closed port]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-connect"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-connect.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-connect.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rate rules (detection_filter) need real timing from the real nmap binary
- **Server/client:** victim nginx:1.27-alpine; generator alpine:3.20 + apk nmap, curl (built from generator-image/)
- **Command:** `cyberlab run <lab> attack-connect`
- **Environment:** `MODE=attack-connect`, `PCAP=attack-connect`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-connect.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh victim attack-connect` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1046-scan-generator:latest` | `sha256:156254e87d38` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `dd997d7696883015…` | same |
| [`scan.sh`](../scan.sh) | `1656098547424826…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `c6e822637edd053c…` | same |

Generator output (last 8 lines of [`attack-connect.generator.log`](attack-connect.generator.log)):

```text
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-02 20:17 UTC
Nmap scan report for victim (172.22.0.1)
Host is up (0.000052s latency).
Not shown: 1023 closed tcp ports (conn-refused)
PORT   STATE SERVICE
80/tcp open  http

Nmap done: 1 IP address (1 host up) scanned in 0.04 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1046-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-connect` with the copy as `<lab-dir>`. It regenerates `out/attack-connect.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
