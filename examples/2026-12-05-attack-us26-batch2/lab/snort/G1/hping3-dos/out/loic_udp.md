# loic_udp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:14:01Z; regenerate with: cyberlab doc <lab> loic_udp.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:14:00Z |
| Frames | 1630 (ether, pcap) |
| Duration | 4.582097 seconds (first packet 2026-12-05 21:13:43.105461 UTC) |
| Size | 121587 bytes |
| SHA-256 | `c05b86321bb5beae080a273b2e15c9fd7e34aadcc74254f0fa29d081689b2555` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.3`** (lab service `generator`, built from `generator-image/`) talks to **Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.3<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::4c6c:2fff:fe77:f6ee"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::242f:19ff:fe1e:7618"]
  end
  n0 -- "1600 frames" --> n1
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -- "6 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `c6:dd:07:89:d4:ee` | `generator` (built from `generator-image/`) | 1600 | 6 | Docker, while the lab ran |
| Server | `203.0.113.2` | `e2:fb:56:c4:6e:6c` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 6 | 1600 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::4c6c:2fff:fe77:f6ee` | `4e:6c:2f:77:f6:ee` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::242f:19ff:fe1e:7618` | `26:2f:19:1e:76:18` | — | 12 | 0 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.2` (`victim`), `203.0.113.3` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network DoS: Direct Network Flood |
| ATT&CK technique | [T1498.002](https://attack.mitre.org/techniques/T1498/002/) | Network DoS: Reflection Amplification |
| ATT&CK technique | [T1499.001](https://attack.mitre.org/techniques/T1499/001/) | Endpoint DoS: OS Exhaustion Flood |
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Endpoint DoS: Service Exhaustion Flood (all ATT&CK Enterprise, confirmed by fetch_intel.py in this run) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** hping3 (antirez/hping master) run with the documented flags for each flood; hping2.h pins the defaults relied on (DEFAULT_SRCWINSIZE 512, data_size 0). Deviations from a real campaign: counts capped (-c) so the run ends; spoofing confined to lab addresses except the spoofed-SYN flood which uses --rand-source (arbitrary source, no egress on the internal lab net); Smurf uses a unicast reflector stand-in (the victim answers its own spoofed echo requests) since Docker/Linux drops directed broadcast

## What it contains

- **Protocol:** UDP/53, UDP/19 (chargen), ICMP echo, TCP/80 — all cleartext, all IPv4
- **Made for:** snort-rule-generator (test_rule.sh --attack/--benign; snort.sh probe) for issue #91 batch 2 group G1
- **Mission scope:** hping3-generated network/endpoint DoS floods for ATT&CK T1498.001/T1498.002/T1499.001/T1499.002, plus one benign trace; for the snort-rule-generator skill

### Exchange

30 of 1630 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;4c6c#58;2fff#58;fe77#58;f6ee
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;242f#58;19ff#58;fe1e#58;7618
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.026 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.026 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.276 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.384 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.409 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.409 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.527 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.659 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.727 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [11] 0.910 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [13] 1.110 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [14] 1.165 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.384 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.549 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.802 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.232 s UDP 47742 → 80 Len=12
  p1-->>p0: [19] 2.232 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [20] 2.232 s UDP 47742 → 80 Len=19
  p1-->>p0: [21] 2.232 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [22] 2.232 s UDP 47742 → 80 Len=12
  p1-->>p0: [23] 2.232 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [24] 2.232 s UDP 47742 → 80 Len=15
  p1-->>p0: [25] 2.232 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [26] 2.233 s UDP 47742 → 80 Len=12
  p1-->>p0: [27] 2.233 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [28] 2.233 s UDP 47742 → 80 Len=19
  p1-->>p0: [29] 2.233 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [30] 2.233 s UDP 47742 → 80 Len=12
  Note over p0,p1: 1600 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4"]
  y-axis "frames"
  bar [3, 2, 3, 2, 2, 2, 1, 1, 0, 1, 0, 625, 739, 243, 0, 1, 1, 1, 1, 0, 1, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 1600
  "MDNS" : 24
  "ICMP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1630 bytes:95483
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:1606 bytes:90547
    udp                                  frames:1600 bytes:90038
      data                               frames:1600 bytes:90038
    icmp                                 frames:6 bytes:509
      data                               frames:6 bytes:509
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2                6 509 bytes    1600 90 kB        1606 90 kB         2.231646000         0.4357
```

Packets (first 40 of 1630) (`tshark -n -r loic_udp.pcap`):

```text
    1   0.000000 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.025617 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.e.6.f.7.7.e.f.f.f.f.2 …
    3   0.025645 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.276275 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.e.6.f.7.7.e.f.f.f.f.2 …
    5   0.384102 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.409315 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.1.6.7.e.1.e.f.f.f.9.1 …
    7   0.409363 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.526798 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.e.6.f.7.7.e.f.f.f.f.2 …
    9   0.658917 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.1.6.7.e.1.e.f.f.f.9.1 …
   10   0.726936 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::4c6c:2fff:fe77:f6ee PTR, cache flush dgx-spark.local SRV, cac …
   11   0.910489 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.1.6.7.e.1.e.f.f.f.9.1 …
   12   0.999824 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.110225 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::242f:19ff:fe1e:7618 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.165151 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.384383 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.548660 fe80::242f:19ff:fe1e:7618 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.802427 fe80::4c6c:2fff:fe77:f6ee → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::4c6c:2fff:fe77:f6ee PTR, cache flush dgx-spark.local SRV, cac …
   18   2.231646  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   19   2.231668  203.0.113.2 → 203.0.113.3  ICMP 82 Destination unreachable (Port unreachable)
   20   2.231942  203.0.113.3 → 203.0.113.2  UDP 61 47742 → 80 Len=19
   21   2.231944  203.0.113.2 → 203.0.113.3  ICMP 89 Destination unreachable (Port unreachable)
   22   2.232202  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   23   2.232206  203.0.113.2 → 203.0.113.3  ICMP 82 Destination unreachable (Port unreachable)
   24   2.232484  203.0.113.3 → 203.0.113.2  UDP 57 47742 → 80 Len=15
   25   2.232497  203.0.113.2 → 203.0.113.3  ICMP 85 Destination unreachable (Port unreachable)
   26   2.232758  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   27   2.232762  203.0.113.2 → 203.0.113.3  ICMP 82 Destination unreachable (Port unreachable)
   28   2.233022  203.0.113.3 → 203.0.113.2  UDP 61 47742 → 80 Len=19
   29   2.233027  203.0.113.2 → 203.0.113.3  ICMP 89 Destination unreachable (Port unreachable)
   30   2.233284  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   31   2.233548  203.0.113.3 → 203.0.113.2  UDP 60 47742 → 80 Len=18
   32   2.233800  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   33   2.234065  203.0.113.3 → 203.0.113.2  UDP 58 47742 → 80 Len=16
   34   2.234351  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   35   2.234673  203.0.113.3 → 203.0.113.2  UDP 58 47742 → 80 Len=16
   36   2.234971  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   37   2.235258  203.0.113.3 → 203.0.113.2  UDP 59 47742 → 80 Len=17
   38   2.235527  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
   39   2.235784  203.0.113.3 → 203.0.113.2  UDP 62 47742 → 80 Len=20
   40   2.236054  203.0.113.3 → 203.0.113.2  UDP 54 47742 → 80 Len=12
… 1590 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## loic_udp.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001 https://attack.mitre.org/techniques/T1498/001/
- ATT&CK T1498.002 https://attack.mitre.org/techniques/T1498/002/
- ATT&CK T1499.001 https://attack.mitre.org/techniques/T1499/001/
- ATT&CK T1499.002 https://attack.mitre.org/techniques/T1499/002/
- hping3 source: https://github.com/antirez/hping (hping2.h defaults; sendtcp.c window; datafiller.c payload)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport==80 && ip.dst==203.0.113.2", "min": 1200, "claim": "LOIC UDP flood: >=1200 datagrams to the victim"},
  {"filter": "udp contains \"U dun goofed\"", "min": 1200, "claim": "each datagram carries LOIC's default message 'U dun goofed'"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1630 frames (1..40000)
- PASS 'udp.dstport==80 && ip.dst==203.0.113.2' matches 1606 frame(s), expected 1200..∞ [claim: LOIC UDP flood: >=1200 datagrams to the victim]
- PASS 'udp contains "U dun goofed"' matches 1606 frame(s), expected 1200..∞ [claim: each datagram carries LOIC's default message 'U dun goofed']

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode loic_udp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/loic_udp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/loic_udp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> loic_udp`
- **Environment:** `MODE=loic_udp`, `PCAP=loic_udp`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/loic_udp.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py loic_udp` |
| victim | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/victim_responder.py` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g1s-hping3-dos-generator:latest` | `sha256:ec48b9a19f3a` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `(untagged)` | `sha256:f5ebb705d755` | `python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`dhcp_flood.py`](../dhcp_flood.py) | `9f6289d0485bf829…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `d5b71388fc384a33…` | same |
| [`hping3_driver.py`](../hping3_driver.py) | `e56b292a0e6158f3…` | same |
| [`loic_udp.py`](../loic_udp.py) | `391d6339fe8123cd…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 2 lines of [`loic_udp.generator.log`](loic_udp.generator.log)):

```text
+ python3 /lab/loic_udp.py 203.0.113.2
loic udp sent 1600
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> loic_udp` with the copy as `<lab-dir>`. It regenerates `out/loic_udp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
