# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:31:32Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap -sS -p 1-1000, -sT --top-ports 100, -sU --top-ports 25, -sV -p 80, all from one source to one host; rule 265: 20 distinct TCP ports probed from one source to one host within 5 s, fires; rule 266: 20 distinct UDP ports within 5 s, fires.

| | |
|---|---|
| Mission | real nmap port scans (SYN, connect, UDP, version) of one web server, and normal page loads plus UDP queries to the same server, for MMT rules 265 and 266 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `265.port_scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:25:05Z |
| Frames | 2375 (ether, pcap) |
| Duration | 8.292377 seconds (first packet 2026-12-02 20:24:48.785000 UTC) |
| Size | 181750 bytes |
| SHA-256 | `26e2cef829aec6a7bec4b20009c4f670aa1b252bc1651a7b9731a13c449aecb4` |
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
  n0 -- "1224 frames" --> n1
  n1 -- "1151 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `72:7e:60:a4:6a:4b` | `generator` (built from `generator-image/`) | 1224 | 1151 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `b6:d0:0a:4c:83:f9` | `victim` (`nginx:1.27-alpine`) | 1151 | 1224 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 2375 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 62982 → 143 [SYN]
  p1-->>p0: [2] 0.000 s TCP 143 → 62982 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 62982 → 554 [SYN]
  p1-->>p0: [4] 0.000 s TCP 554 → 62982 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 62982 → 22 [SYN]
  p1-->>p0: [6] 0.000 s TCP 22 → 62982 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 62982 → 113 [SYN]
  p1-->>p0: [8] 0.000 s TCP 113 → 62982 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 62982 → 445 [SYN]
  p1-->>p0: [10] 0.000 s TCP 445 → 62982 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 62982 → 53 [SYN]
  p1-->>p0: [12] 0.000 s TCP 53 → 62982 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 62982 → 139 [SYN]
  p1-->>p0: [14] 0.000 s TCP 139 → 62982 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 62982 → 111 [SYN]
  p1-->>p0: [16] 0.000 s TCP 111 → 62982 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 62982 → 587 [SYN]
  p1-->>p0: [18] 0.000 s TCP 587 → 62982 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 62982 → 21 [SYN]
  p1-->>p0: [20] 0.000 s TCP 21 → 62982 [RST, ACK]
  p0->>p1: [21] 0.000 s TCP 62982 → 995 [SYN]
  p1-->>p0: [22] 0.000 s TCP 995 → 62982 [RST, ACK]
  p0->>p1: [23] 0.000 s TCP 62982 → 993 [SYN]
  p1-->>p0: [24] 0.000 s TCP 993 → 62982 [RST, ACK]
  p0->>p1: [25] 0.000 s TCP 62982 → 199 [SYN]
  p1-->>p0: [26] 0.000 s TCP 199 → 62982 [RST, ACK]
  p0->>p1: [27] 0.000 s TCP 62982 → 135 [SYN]
  p1-->>p0: [28] 0.000 s TCP 135 → 62982 [RST, ACK]
  p0->>p1: [29] 0.000 s TCP 62982 → 80 [SYN]
  p0->>p1: [31] 0.000 s TCP 62982 → 80 [RST]
  Note over p0,p1: 2345 more frame(s) not drawn, 64 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8"]
  y-axis "frames"
  bar [2238, 0, 29, 17, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 85]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2278
  "UDP" : 30
  "HTTP" : 16
  "ICMP" : 7
  "TFTP" : 7
  "MDNS" : 6
  "DNS" : 6
  "other" : 25
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2375 bytes:143726
  ip                                     frames:2375 bytes:143726
    tcp                                  frames:2294 bytes:136892
      http                               frames:16 bytes:5895
        data-text-lines                  frames:8 bytes:4200
          tcp.segments                   frames:4 bytes:2724
    udp                                  frames:74 bytes:6194
      ntp                                frames:2 bytes:180
      rpc                                frames:5 bytes:410
        portmap                          frames:3 bytes:246
      data                               frames:13 bytes:1056
      isakmp                             frames:2 bytes:480
      dhcp                               frames:2 bytes:572
      mdns                               frames:6 bytes:532
      dns                                frames:6 bytes:428
      l2tp                               frames:4 bytes:390
        ppp                              frames:2 bytes:186
          data                           frames:2 bytes:186
      ssdp                               frames:2 bytes:272
      snmp                               frames:2 bytes:204
      rip                                frames:2 bytes:132
      nbns                               frames:3 bytes:276
      tftp                               frames:7 bytes:506
    icmp                                 frames:7 bytes:640
      ntp                                frames:2 bytes:236
      rpc                                frames:1 bytes:110
        portmap                          frames:1 bytes:110
      data                               frames:1 bytes:84
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1151 67 kB        1224 76 kB        2375 143 kB        0.000000000         8.2924
```

Packets (first 40 of 2375) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 54 143 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000043   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 554 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000050   172.22.0.1 → 172.22.0.2   TCP 54 554 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000065   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000072   172.22.0.1 → 172.22.0.2   TCP 54 22 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000085   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    8   0.000091   172.22.0.1 → 172.22.0.2   TCP 54 113 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000104   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   10   0.000110   172.22.0.1 → 172.22.0.2   TCP 54 445 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000123   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   12   0.000128   172.22.0.1 → 172.22.0.2   TCP 54 53 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000141   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 139 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   14   0.000146   172.22.0.1 → 172.22.0.2   TCP 54 139 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000162   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   16   0.000168   172.22.0.1 → 172.22.0.2   TCP 54 111 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000181   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   18   0.000187   172.22.0.1 → 172.22.0.2   TCP 54 587 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000199   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   20   0.000204   172.22.0.1 → 172.22.0.2   TCP 54 21 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000252   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 995 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   22   0.000259   172.22.0.1 → 172.22.0.2   TCP 54 995 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000272   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   24   0.000278   172.22.0.1 → 172.22.0.2   TCP 54 993 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25   0.000291   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   26   0.000297   172.22.0.1 → 172.22.0.2   TCP 54 199 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.000310   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   28   0.000316   172.22.0.1 → 172.22.0.2   TCP 54 135 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.000328   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   30   0.000344   172.22.0.1 → 172.22.0.2   TCP 58 80 → 62982 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   31   0.000355   172.22.0.2 → 172.22.0.1   TCP 54 62982 → 80 [RST] Seq=1 Win=0 Len=0
   32   0.000369   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   33   0.000375   172.22.0.1 → 172.22.0.2   TCP 54 25 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000389   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   35   0.000395   172.22.0.1 → 172.22.0.2   TCP 54 23 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000408   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000413   172.22.0.1 → 172.22.0.2   TCP 54 443 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000436   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000442   172.22.0.1 → 172.22.0.2   TCP 54 110 → 62982 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000458   172.22.0.2 → 172.22.0.1   TCP 58 62982 → 256 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 2335 more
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
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  A->>V: nmap -sS, 1000 SYN probes, about 1 s
  A->>V: nmap -sT, 100 connect probes
  A->>V: nmap -sU, 25 UDP probes, one retry
  A->>V: nmap -sV, HTTP probes to port 80
```

Expected verdicts: rule 265 fires (SYN and connect scans), rule 266 fires (UDP scan). Real capture.

### References

- [Nmap reference guide: Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html) — what -sS, -sT, -sU and -sV send
- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the technique
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html) — the attack pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 1000, "claim": "SYN probes to at least 1000 different TCP ports (SYN scan 1-1000 plus connect scan)"},
  {"filter": "tcp.flags.reset == 1", "min": 900, "claim": "RST from the closed ports"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.options.mss_val", "min": 100, "claim": "SYN probes carry an MSS option (nmap raw SYNs and kernel connect SYNs alike)"},
  {"filter": "udp && !icmp", "distinct": "udp.dstport", "min": 20, "claim": "UDP probes to at least 20 different ports"},
  {"filter": "http.request", "min": 1, "claim": "version scan sends HTTP probes to port 80"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2375 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1109 frame(s) with 1055 distinct tcp.dstport value(s), expected 1000..∞ [claim: SYN probes to at least 1000 different TCP ports (SYN scan 1-1000 plus connect scan)]
- PASS 'tcp.flags.reset == 1' matches 1101 frame(s), expected 900..∞ [claim: RST from the closed ports]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.options.mss_val' matches 1109 frame(s), expected 100..∞ [claim: SYN probes carry an MSS option (nmap raw SYNs and kernel connect SYNs alike)]
- PASS 'udp && !icmp' matches 74 frame(s) with 25 distinct udp.dstport value(s), expected 20..∞ [claim: UDP probes to at least 20 different ports]
- PASS 'http.request' matches 10 frame(s), expected 1..∞ [claim: version scan sends HTTP probes to port 80]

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

- **Generator:** lab — the rules count distinct ports in a time window, so they need nmap's real timing and the victim's real RST/ICMP answers
- **Server/client:** nginx:1.27-alpine victim; alpine:3.20 + apk nmap (7.95) and python3 generator
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| `cyberlab-265-port-scan-generator:latest` | `sha256:e3820196bfbe` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
49152/udp open|filtered unknown
49154/udp open|filtered unknown
MAC Address: B6:D0:0A:4C:83:F9 (Unknown)

Nmap done: 1 IP address (1 host up) scanned in 1.84 seconds
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-02 20:24 UTC
Nmap scan report for victim (172.22.0.1)
Host is up (0.000049s latency).

PORT   STATE SERVICE VERSION
80/tcp open  http    nginx 1.27.5
MAC Address: B6:D0:0A:4C:83:F9 (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 6.34 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`265.port_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
