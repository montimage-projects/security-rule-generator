# attack.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T13:51:51Z; regenerate with: cyberlab doc <lab> attack.pcap -->

About 3000 SYNs with a 20-byte TCP header (no options) at 1000/s to port 80; rule 260: 40 option-less SYNs to one destination in one second; fires.

| | |
|---|---|
| Mission | a real hping3 SYN flood against one web server, and plain HTTP traffic to the same server, for MMT rule 260 |
| Lab | `260.hping3_syn_dos` |
| Origin | **lab capture** |
| Created | 2026-12-02T13:51:49Z |
| Frames | 9000 (ether, pcap) |
| Duration | 3.198256 seconds (first packet 2026-12-02 13:51:41.378612 UTC) |
| Size | 642024 bytes |
| SHA-256 | `8bcc2c06df4887e189dad1a7f38f8fc87f817e074e7fafb01d808860c2915b29` |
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
  n0 -- "6000 frames" --> n1
  n1 -- "3000 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `86:72:2c:41:df:6c` | `generator` (built from `generator-image/`) | 6000 | 3000 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `aa:1e:c2:2a:87:89` | `victim` (`nginx:1.27-alpine`) | 3000 | 6000 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TCP 80
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 260, probe_attrs.sh on tcp.flags tcp.data_offset
- **Mission scope:** hping3 TCP SYN flood against an nginx victim, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune SYN DoS rule 260 needs hping3 traces → attack.pcap, benign.pcap

### Exchange

30 of 9000 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 1143 → 80 [SYN]
  p1-->>p0: [2] 0.000 s TCP 80 → 1143 [SYN, ACK]
  p0->>p1: [3] 0.000 s TCP 1143 → 80 [RST]
  p0->>p1: [4] 0.001 s TCP 1144 → 80 [SYN]
  p1-->>p0: [5] 0.001 s TCP 80 → 1144 [SYN, ACK]
  p0->>p1: [6] 0.001 s TCP 1144 → 80 [RST]
  p0->>p1: [7] 0.002 s TCP 1145 → 80 [SYN]
  p1-->>p0: [8] 0.002 s TCP 80 → 1145 [SYN, ACK]
  p0->>p1: [9] 0.002 s TCP 1145 → 80 [RST]
  p0->>p1: [10] 0.003 s TCP 1146 → 80 [SYN]
  p1-->>p0: [11] 0.003 s TCP 80 → 1146 [SYN, ACK]
  p0->>p1: [12] 0.003 s TCP 1146 → 80 [RST]
  p0->>p1: [13] 0.004 s TCP 1147 → 80 [SYN]
  p1-->>p0: [14] 0.004 s TCP 80 → 1147 [SYN, ACK]
  p0->>p1: [15] 0.004 s TCP 1147 → 80 [RST]
  p0->>p1: [16] 0.005 s TCP 1148 → 80 [SYN]
  p1-->>p0: [17] 0.005 s TCP 80 → 1148 [SYN, ACK]
  p0->>p1: [18] 0.005 s TCP 1148 → 80 [RST]
  p0->>p1: [19] 0.006 s TCP 1149 → 80 [SYN]
  p1-->>p0: [20] 0.006 s TCP 80 → 1149 [SYN, ACK]
  p0->>p1: [21] 0.006 s TCP 1149 → 80 [RST]
  p0->>p1: [22] 0.007 s TCP 1150 → 80 [SYN]
  p1-->>p0: [23] 0.007 s TCP 80 → 1150 [SYN, ACK]
  p0->>p1: [24] 0.007 s TCP 1150 → 80 [RST]
  p0->>p1: [25] 0.009 s TCP 1151 → 80 [SYN]
  p1-->>p0: [26] 0.009 s TCP 80 → 1151 [SYN, ACK]
  p0->>p1: [27] 0.009 s TCP 1151 → 80 [RST]
  p0->>p1: [28] 0.010 s TCP 1152 → 80 [SYN]
  p1-->>p0: [29] 0.010 s TCP 80 → 1152 [SYN, ACK]
  p0->>p1: [30] 0.010 s TCP 1152 → 80 [RST]
  Note over p0,p1: 8970 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [561, 555, 564, 564, 564, 570, 576, 570, 567, 567, 549, 561, 555, 552, 558, 567]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 9000
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:9000 bytes:498000
  ip                                     frames:9000 bytes:498000
    tcp                                  frames:9000 bytes:498000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              3000 174 kB       6000 324 kB       9000 498 kB        0.000000000         3.1983
```

Packets (first 40 of 9000) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 54 1143 → 80 [SYN] Seq=0 Win=512 Len=0
    2   0.000019   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1143 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    3   0.000030   172.22.0.2 → 172.22.0.1   TCP 54 1143 → 80 [RST] Seq=1 Win=0 Len=0
    4   0.001060   172.22.0.2 → 172.22.0.1   TCP 54 1144 → 80 [SYN] Seq=0 Win=512 Len=0
    5   0.001069   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1144 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    6   0.001077   172.22.0.2 → 172.22.0.1   TCP 54 1144 → 80 [RST] Seq=1 Win=0 Len=0
    7   0.002100   172.22.0.2 → 172.22.0.1   TCP 54 1145 → 80 [SYN] Seq=0 Win=512 Len=0
    8   0.002110   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1145 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    9   0.002118   172.22.0.2 → 172.22.0.1   TCP 54 1145 → 80 [RST] Seq=1 Win=0 Len=0
   10   0.003140   172.22.0.2 → 172.22.0.1   TCP 54 1146 → 80 [SYN] Seq=0 Win=512 Len=0
   11   0.003148   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1146 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   12   0.003155   172.22.0.2 → 172.22.0.1   TCP 54 1146 → 80 [RST] Seq=1 Win=0 Len=0
   13   0.004215   172.22.0.2 → 172.22.0.1   TCP 54 1147 → 80 [SYN] Seq=0 Win=512 Len=0
   14   0.004224   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1147 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   15   0.004231   172.22.0.2 → 172.22.0.1   TCP 54 1147 → 80 [RST] Seq=1 Win=0 Len=0
   16   0.005295   172.22.0.2 → 172.22.0.1   TCP 54 1148 → 80 [SYN] Seq=0 Win=512 Len=0
   17   0.005303   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1148 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   18   0.005310   172.22.0.2 → 172.22.0.1   TCP 54 1148 → 80 [RST] Seq=1 Win=0 Len=0
   19   0.006374   172.22.0.2 → 172.22.0.1   TCP 54 1149 → 80 [SYN] Seq=0 Win=512 Len=0
   20   0.006383   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1149 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   21   0.006389   172.22.0.2 → 172.22.0.1   TCP 54 1149 → 80 [RST] Seq=1 Win=0 Len=0
   22   0.007443   172.22.0.2 → 172.22.0.1   TCP 54 1150 → 80 [SYN] Seq=0 Win=512 Len=0
   23   0.007452   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1150 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   24   0.007458   172.22.0.2 → 172.22.0.1   TCP 54 1150 → 80 [RST] Seq=1 Win=0 Len=0
   25   0.008522   172.22.0.2 → 172.22.0.1   TCP 54 1151 → 80 [SYN] Seq=0 Win=512 Len=0
   26   0.008531   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1151 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   27   0.008537   172.22.0.2 → 172.22.0.1   TCP 54 1151 → 80 [RST] Seq=1 Win=0 Len=0
   28   0.009589   172.22.0.2 → 172.22.0.1   TCP 54 1152 → 80 [SYN] Seq=0 Win=512 Len=0
   29   0.009597   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1152 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   30   0.009604   172.22.0.2 → 172.22.0.1   TCP 54 1152 → 80 [RST] Seq=1 Win=0 Len=0
   31   0.010656   172.22.0.2 → 172.22.0.1   TCP 54 1153 → 80 [SYN] Seq=0 Win=512 Len=0
   32   0.010664   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1153 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   33   0.010671   172.22.0.2 → 172.22.0.1   TCP 54 1153 → 80 [RST] Seq=1 Win=0 Len=0
   34   0.011734   172.22.0.2 → 172.22.0.1   TCP 54 1154 → 80 [SYN] Seq=0 Win=512 Len=0
   35   0.011742   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1154 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   36   0.011748   172.22.0.2 → 172.22.0.1   TCP 54 1154 → 80 [RST] Seq=1 Win=0 Len=0
   37   0.012767   172.22.0.2 → 172.22.0.1   TCP 54 1155 → 80 [SYN] Seq=0 Win=512 Len=0
   38   0.012775   172.22.0.1 → 172.22.0.2   TCP 58 80 → 1155 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   39   0.012782   172.22.0.2 → 172.22.0.1   TCP 54 1155 → 80 [RST] Seq=1 Win=0 Len=0
   40   0.013835   172.22.0.2 → 172.22.0.1   TCP 54 1156 → 80 [SYN] Seq=0 Win=512 Len=0
… 8960 more
```

</details>

## Mechanism: hping3 SYN flood

**Who is who:** the attacker is the lab's `generator` service (hping3 on Debian); the victim is the `victim` service (nginx on port 80). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, hping3 -S)
  participant V as Victim (nginx :80)
  loop 3000 times, every 1 ms
    A->>V: SYN (20-byte TCP header, no options, window 64)
    V-->>A: SYN, ACK (half-open connection)
    A->>V: RST (the attacker's kernel knows no such connection)
  end
```

A SYN flood fills the victim's backlog of half-open connections. hping3 builds the TCP header itself: by default it carries no TCP options (window 64), while every SYN a normal operating system sends carries at least an MSS option. The rate and the bare header are what a detector keys on.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: 3000 option-less SYNs at 1000 per second
  V-->>A: SYN, ACK each
```

### References

- https://linux.die.net/man/8/hping3
- https://www.rfc-editor.org/rfc/rfc4987

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags == 0x002 && tcp.hdr_len == 20 && tcp.dstport == 80", "min": 2500, "claim": "about 3000 option-less SYNs to port 80 (hping3 default header)"},
  {"filter": "tcp.flags == 0x012", "min": 100, "claim": "the victim answers SYN-ACK"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 9000 frames (1..10000)
- PASS 'tcp.flags == 0x002 && tcp.hdr_len == 20 && tcp.dstport == 80' matches 3000 frame(s), expected 2500..∞ [claim: about 3000 option-less SYNs to port 80 (hping3 default header)]
- PASS 'tcp.flags == 0x012' matches 3000 frame(s), expected 100..∞ [claim: the victim answers SYN-ACK]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule depends on a rate and on hping3's real header layout
- **Server/client:** nginx:1.27-alpine victim; debian:bookworm-slim + apt hping3, curl generator
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-260hping3_syn_dos-generator:latest` | `sha256:3ae015265735` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `debian:bookworm-slim` | `sha256:734a72b3d614` | `debian@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `9d7bc9f5ba0d6800…` | same |
| [`gen.sh`](../gen.sh) | `0f9144b25c7759f1…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `eec23cff3fdf828d…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2986 win=64240 rtt=0.3 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2987 win=64240 rtt=1.3 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2988 win=64240 rtt=0.2 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2989 win=64240 rtt=1.1 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2990 win=64240 rtt=0.1 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2991 win=64240 rtt=1.1 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2992 win=64240 rtt=2.0 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2993 win=64240 rtt=0.9 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2994 win=64240 rtt=1.9 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2995 win=64240 rtt=0.9 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2996 win=64240 rtt=1.8 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2997 win=64240 rtt=0.8 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2998 win=64240 rtt=1.7 ms
len=44 ip=172.22.0.1 ttl=64 DF id=0 sport=80 flags=SA seq=2999 win=64240 rtt=0.6 ms
hping3 exit 0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`260.hping3_syn_dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
