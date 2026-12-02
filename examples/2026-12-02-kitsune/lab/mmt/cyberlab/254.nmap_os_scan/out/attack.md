# attack.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T13:51:16Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap -O probes: T3 (SYN+FIN+PSH+URG, win 256), T5 (SYN win 31337), T7 (FIN+PSH+URG, win 65535), ECN (SYN+ECE+CWR, win 3), U1; rule 254: 2 different OS probes same src to dst within 5 s; fires.

| | |
|---|---|
| Mission | real nmap -O OS-detection probes against one web server, and plain HTTP traffic to the same server, for MMT rule 254 |
| Lab | `254.nmap_os_scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T13:51:15Z |
| Frames | 52 (ether, pcap) |
| Duration | 1.124852 second (first packet 2026-12-02 13:51:09.325360 UTC) |
| Size | 5272 bytes |
| SHA-256 | `75ce42c96550f40e4be503953df9a3629ee80605c282c9c61da6f66ed3ce855b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "34 frames" --> n1
  n1 -- "18 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `a6:18:a3:9c:b7:46` | `generator` (built from `generator-image/`) | 34 | 18 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ee:ed:0c:ce:ff:59` | `victim` (`nginx:1.27-alpine`) | 18 | 34 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TCP (ports 22, 80, 443, 8080), UDP and ICMP probes from nmap -O
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 254, probe_attrs.sh on tcp.flags tcp.window
- **Mission scope:** nmap OS detection (TCP/UDP/ICMP probes of nmap -O) against an nginx victim, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune OS Scan rule 254 needs nmap -O traces → attack.pcap, benign.pcap

### Exchange

30 of 52 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 58875 → 8080 [SYN]
  p1-->>p0: [2] 0.000 s TCP 8080 → 58875 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 58875 → 443 [SYN]
  p1-->>p0: [4] 0.000 s TCP 443 → 58875 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 58875 → 80 [SYN]
  p0->>p1: [7] 0.000 s TCP 58875 → 80 [RST]
  p0->>p1: [8] 0.000 s TCP 58875 → 22 [SYN]
  p1-->>p0: [9] 0.000 s TCP 22 → 58875 [RST, ACK]
  p0->>p1: [10] 0.119 s TCP 40882 → 80 [SYN]
  p0->>p1: [12] 0.119 s TCP 40882 → 80 [RST]
  p0->>p1: [13] 0.219 s TCP 40883 → 80 [SYN]
  p0->>p1: [15] 0.219 s TCP 40883 → 80 [RST]
  p0->>p1: [16] 0.319 s TCP 40884 → 80 [SYN]
  p0->>p1: [18] 0.319 s TCP 40884 → 80 [RST]
  p0->>p1: [19] 0.420 s TCP 40885 → 80 [SYN]
  p0->>p1: [21] 0.420 s TCP 40885 → 80 [RST]
  p0->>p1: [22] 0.520 s TCP 40886 → 80 [SYN]
  p0->>p1: [24] 0.520 s TCP 40886 → 80 [RST]
  p0->>p1: [25] 0.620 s TCP 40887 → 80 [SYN]
  p0->>p1: [27] 0.620 s TCP 40887 → 80 [RST]
  p0->>p1: [28] 0.645 s ICMP Echo (ping) request  id=0xefb0, seq=295/9985, ttl=37
  p1-->>p0: [29] 0.645 s ICMP Echo (ping) reply    id=0xefb0, seq=295/9985, ttl=6…
  p0->>p1: [30] 0.670 s ICMP Echo (ping) request  id=0xefb1, seq=296/10241, ttl=…
  p1-->>p0: [31] 0.670 s ICMP Echo (ping) reply    id=0xefb1, seq=296/10241, ttl=…
  p0->>p1: [32] 0.695 s UDP 37215 → 34350 Len=300
  p1-->>p0: [33] 0.695 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [34] 0.720 s TCP 40894 → 80 [SYN, ECE, CWR, Reserved]
  p0->>p1: [36] 0.720 s TCP 40894 → 80 [RST]
  p0->>p1: [38] 0.770 s TCP 40897 → 80 [FIN, SYN, PSH, URG] Urg=0
  p1-->>p0: [40] 0.796 s TCP 80 → 40898 [RST]
  Note over p0,p1: 22 more frame(s) not drawn, 15 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1"]
  y-axis "frames"
  bar [9, 0, 3, 0, 3, 0, 3, 0, 3, 0, 3, 0, 5, 4, 4, 3, 4, 3, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 46
  "ICMP" : 5
  "UDP" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:52 bytes:4416
  ip                                     frames:52 bytes:4416
    tcp                                  frames:46 bytes:2996
    icmp                                 frames:5 bytes:1078
      data                               frames:1 bytes:370
    udp                                  frames:1 bytes:342
      data                               frames:1 bytes:342
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                18 1666 bytes      34 2750 bytes      52 4416 bytes     0.000000000         1.1249
```

Packets (first 40 of 52) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 58875 → 8080 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000044   172.22.0.1 → 172.22.0.2   TCP 54 8080 → 58875 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000184   172.22.0.2 → 172.22.0.1   TCP 58 58875 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000205   172.22.0.1 → 172.22.0.2   TCP 54 443 → 58875 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000241   172.22.0.2 → 172.22.0.1   TCP 58 58875 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000274   172.22.0.1 → 172.22.0.2   TCP 58 80 → 58875 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    7   0.000297   172.22.0.2 → 172.22.0.1   TCP 54 58875 → 80 [RST] Seq=1 Win=0 Len=0
    8   0.000433   172.22.0.2 → 172.22.0.1   TCP 58 58875 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    9   0.000438   172.22.0.1 → 172.22.0.2   TCP 54 22 → 58875 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   10   0.119237   172.22.0.2 → 172.22.0.1   TCP 74 40882 → 80 [SYN] Seq=0 Win=1 Len=0 WS=1024 MSS=1460 TSval=4294967295 TSecr=0 SACK_PERM
   11   0.119254   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40882 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052851482 TSecr=4294967295 WS=128
   12   0.119263   172.22.0.2 → 172.22.0.1   TCP 54 40882 → 80 [RST] Seq=1 Win=0 Len=0
   13   0.219427   172.22.0.2 → 172.22.0.1   TCP 74 40883 → 80 [SYN] Seq=0 Win=63 Len=0 MSS=1400 WS=1 SACK_PERM TSval=4294967295 TSecr=0
   14   0.219451   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40883 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052851582 TSecr=4294967295 WS=128
   15   0.219465   172.22.0.2 → 172.22.0.1   TCP 54 40883 → 80 [RST] Seq=1 Win=0 Len=0
   16   0.319455   172.22.0.2 → 172.22.0.1   TCP 74 40884 → 80 [SYN] Seq=0 Win=4 Len=0 TSval=4294967295 TSecr=0 WS=32 MSS=640
   17   0.319470   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40884 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 TSval=4052851682 TSecr=4294967295 WS=128
   18   0.319479   172.22.0.2 → 172.22.0.1   TCP 54 40884 → 80 [RST] Seq=1 Win=0 Len=0
   19   0.419600   172.22.0.2 → 172.22.0.1   TCP 70 40885 → 80 [SYN] Seq=0 Win=4 Len=0 SACK_PERM TSval=4294967295 TSecr=0 WS=1024
   20   0.419657   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40885 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052851782 TSecr=4294967295 WS=128
   21   0.419687   172.22.0.2 → 172.22.0.1   TCP 54 40885 → 80 [RST] Seq=1 Win=0 Len=0
   22   0.519786   172.22.0.2 → 172.22.0.1   TCP 74 40886 → 80 [SYN] Seq=0 Win=16 Len=0 MSS=536 SACK_PERM TSval=4294967295 TSecr=0 WS=1024
   23   0.519843   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40886 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052851882 TSecr=4294967295 WS=128
   24   0.519871   172.22.0.2 → 172.22.0.1   TCP 54 40886 → 80 [RST] Seq=1 Win=0 Len=0
   25   0.619926   172.22.0.2 → 172.22.0.1   TCP 70 40887 → 80 [SYN] Seq=0 Win=512 Len=0 MSS=265 SACK_PERM TSval=4294967295 TSecr=0
   26   0.619962   172.22.0.1 → 172.22.0.2   TCP 70 80 → 40887 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052851982 TSecr=4294967295
   27   0.619984   172.22.0.2 → 172.22.0.1   TCP 54 40887 → 80 [RST] Seq=1 Win=0 Len=0
   28   0.645078   172.22.0.2 → 172.22.0.1   ICMP 162 Echo (ping) request  id=0xefb0, seq=295/9985, ttl=37
   29   0.645129   172.22.0.1 → 172.22.0.2   ICMP 162 Echo (ping) reply    id=0xefb0, seq=295/9985, ttl=64 (request in 28)
   30   0.670142   172.22.0.2 → 172.22.0.1   ICMP 192 Echo (ping) request  id=0xefb1, seq=296/10241, ttl=59
   31   0.670158   172.22.0.1 → 172.22.0.2   ICMP 192 Echo (ping) reply    id=0xefb1, seq=296/10241, ttl=64 (request in 30)
   32   0.695212   172.22.0.2 → 172.22.0.1   UDP 342 37215 → 34350 Len=300
   33   0.695260   172.22.0.1 → 172.22.0.2   ICMP 370 Destination unreachable (Port unreachable)
   34   0.720330   172.22.0.2 → 172.22.0.1   TCP 66 40894 → 80 [SYN, ECE, CWR, Reserved] Seq=0 Win=3 Len=0 WS=1024 MSS=1460 SACK_PERM
   35   0.720382   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40894 [SYN, ACK, ECE] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460 SACK_PERM WS=128
   36   0.720407   172.22.0.2 → 172.22.0.1   TCP 54 40894 → 80 [RST] Seq=1 Win=0 Len=0
   37   0.745404   172.22.0.2 → 172.22.0.1   TCP 74 40896 → 80 [<None>] Seq=1 Win=128 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   38   0.770492   172.22.0.2 → 172.22.0.1   TCP 74 40897 → 80 [FIN, SYN, PSH, URG] Seq=0 Win=256 Urg=0 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   39   0.795540   172.22.0.2 → 172.22.0.1   TCP 74 40898 → 80 [ACK] Seq=1 Ack=1 Win=1024 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   40   0.795565   172.22.0.1 → 172.22.0.2   TCP 54 80 → 40898 [RST] Seq=1 Win=0 Len=0
… 12 more
```

</details>

## Mechanism: nmap OS detection (-O)

**Who is who:** the attacker is the lab's `generator` service (nmap on Alpine); the victim is the `victim` service (nginx, port 80 open, 22/443/8080 closed). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap -O)
  participant V as Victim (nginx)
  A->>V: SYN scan of the 4 ports (find one open, one closed)
  A->>V: SEQ probes: 6 SYNs, windows 1/63/4/4/16/512, TSval 0xFFFFFFFF
  A->>V: ECN probe: SYN+ECE+CWR, window 3
  A->>V: T2-T4 to the open port (no flags / SYN+FIN+PSH+URG / ACK)
  A->>V: T5-T7 to a closed port (SYN win 31337 / ACK / FIN+PSH+URG win 65535)
  A->>V: U1 (UDP to a closed port), IE (2 ICMP echo)
  V-->>A: replies whose fields nmap compares with its fingerprint database
```

nmap guesses the operating system by sending about 16 crafted probes and comparing the replies with its database. Several probes use flag combinations and window sizes that no normal TCP stack sends (SYN with FIN, window 31337), which is what a detector keys on.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: T3 SYN+FIN+PSH+URG win 256 (open port)
  A->>V: T5 SYN win 31337, T7 FIN+PSH+URG win 65535 (closed port)
  A->>V: ECN SYN+ECE+CWR win 3
```

### References

- https://nmap.org/book/osdetect-methods.html

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags == 0x02b && tcp.window_size_value == 256", "min": 1, "claim": "T3 probe: SYN+FIN+PSH+URG, window 256"},
  {"filter": "tcp.flags == 0x029 && tcp.window_size_value == 65535", "min": 1, "claim": "T7 probe: FIN+PSH+URG, window 65535"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 31337", "min": 1, "claim": "T5 probe: SYN window 31337 to a closed port"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.cwr == 1 && tcp.flags.ece == 1 && tcp.window_size_value == 3", "min": 1, "claim": "ECN probe: SYN+ECE+CWR, window 3"},
  {"filter": "udp.dstport && ip.src != ip.dst", "min": 1, "claim": "U1 probe to a closed UDP port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 52 frames (1..10000)
- PASS 'tcp.flags == 0x02b && tcp.window_size_value == 256' matches 4 frame(s), expected 1..∞ [claim: T3 probe: SYN+FIN+PSH+URG, window 256]
- PASS 'tcp.flags == 0x029 && tcp.window_size_value == 65535' matches 1 frame(s), expected 1..∞ [claim: T7 probe: FIN+PSH+URG, window 65535]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 31337' matches 1 frame(s), expected 1..∞ [claim: T5 probe: SYN window 31337 to a closed port]
- PASS 'tcp.flags.syn == 1 && tcp.flags.cwr == 1 && tcp.flags.ece == 1 && tcp.window_size_value == 3' matches 1 frame(s), expected 1..∞ [claim: ECN probe: SYN+ECE+CWR, window 3]
- PASS 'udp.dstport && ip.src != ip.dst' matches 1 frame(s), expected 1..∞ [claim: U1 probe to a closed UDP port]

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

- **Generator:** lab — the rule keys on the exact probe set a real nmap emits; crafting it from the documentation could be wrong
- **Server/client:** nginx:1.27-alpine victim; alpine:3.20 + apk nmap generator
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
| `cyberlab-254nmap_os_scan-generator:latest` | `sha256:cd7e184b2c4a` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `240d624baee63f85…` | same |
| [`gen.sh`](../gen.sh) | `6f3cfda9392ead3d…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `61eac4be93834f26…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text

PORT     STATE  SERVICE
22/tcp   closed ssh
80/tcp   open   http
443/tcp  closed https
8080/tcp closed http-proxy
MAC Address: EE:ED:0C:CE:FF:59 (Unknown)
Device type: general purpose|router
Running: Linux 4.X|5.X, MikroTik RouterOS 7.X
OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5 cpe:/o:mikrotik:routeros:7 cpe:/o:linux:linux_kernel:5.6.3
OS details: Linux 4.15 - 5.19, OpenWrt 21.02 (Linux 5.4), MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3)
Network Distance: 1 hop

OS detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 1.47 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`254.nmap_os_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
