# syn.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:57:07Z; regenerate with: cyberlab doc <lab> syn.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:06Z |
| Frames | 2024 (ether, pcap) |
| Duration | 4.035403 seconds (first packet 2026-12-05 20:56:48.761644 UTC) |
| Size | 145344 bytes |
| SHA-256 | `10c710272849927689929241067f9500c27d89ed9b0b675308aa2aad0511074b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `122.7.110.208`** talks to **Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2002 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>122.7.110.208"]
    n1["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::fcd0:57ff:fec5:e5d8"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::540e:2eff:fed0:737c"]
    n5["Other (no lab container had it: spoofed or outside the lab)<br/>202.124.242.70"]
    others["1998 other address(es)"]
  end
  others -- "1998 frames" --> n1
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n0 -- "1 frame" --> n1
  n5 -- "1 frame" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `122.7.110.208` | `22:ef:06:07:a7:29` | — | 1 | 0 | inferred from the trace |
| Server | `203.0.113.2` | — | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 0 | 2000 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::fcd0:57ff:fec5:e5d8` | `fe:d0:57:c5:e5:d8` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::540e:2eff:fed0:737c` | `56:0e:2e:d0:73:7c` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `202.124.242.70` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `60.155.33.11` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `27.118.61.4` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `87.14.35.166` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `132.46.232.124` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `48.138.188.46` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `144.155.61.186` | `22:ef:06:07:a7:29` | — | 1 | 0 | Docker, while the lab ran |
| … | 1992 more address(es) | | | 1992 | 0 | |

_One address was not recorded and is taken as the main peer of the other. A `Roles:` line at the top of this trace's section in `mechanism.md` names it for certain._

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

30 of 2024 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>122.7.110.208
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;fcd0#58;57ff#58;fec5#58;e5d8
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;540e#58;2eff#58;fed0#58;737c
  participant p5 as Other (no lab container had it: spoofed or outside the lab)<br/>202.124.242.70
  participant px as 10 other addresses
  p2->>p3: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [2] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [3] 0.028 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.028 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [7] 0.279 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.279 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.530 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.530 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.730 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.730 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.065 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [14] 1.065 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [15] 1.074 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.074 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [17] 1.882 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.882 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 1.978 s TCP 2769 → 80 [SYN]
  p5->>p1: [20] 1.978 s TCP 2770 → 80 [SYN]
  px->>p1: [21] 1.979 s TCP 2771 → 80 [SYN]
  px->>p1: [22] 1.979 s TCP 2772 → 80 [SYN]
  px->>p1: [23] 1.979 s TCP 2773 → 80 [SYN]
  px->>p1: [24] 1.979 s TCP 2774 → 80 [SYN]
  px->>p1: [25] 1.979 s TCP 2775 → 80 [SYN]
  px->>p1: [26] 1.980 s TCP 2776 → 80 [SYN]
  px->>p1: [27] 1.980 s TCP 2777 → 80 [SYN]
  px->>p1: [28] 1.980 s TCP 2778 → 80 [SYN]
  px->>p1: [29] 1.980 s TCP 2779 → 80 [SYN]
  px->>p1: [30] 1.980 s TCP 2780 → 80 [SYN]
  Note over p0,p1: 1994 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [6, 2, 2, 2, 0, 4, 0, 0, 0, 121, 1069, 812, 0, 0, 0, 2, 2, 0, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2000
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2024 bytes:112936
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:2000 bytes:108000
    tcp                                  frames:2000 bytes:108000
```

IPv4 conversations (2000, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
122.7.110.208        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.978199000         0.0000
202.124.242.70       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.978400000         0.0000
60.155.33.11         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.978604000         0.0000
27.118.61.4          <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.978809000         0.0000
87.14.35.166         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979028000         0.0000
132.46.232.124       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979223000         0.0000
48.138.188.46        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979394000         0.0000
144.155.61.186       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979555000         0.0000
236.11.184.141       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979717000         0.0000
158.117.110.92       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.979879000         0.0000
243.58.124.29        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980040000         0.0000
170.106.0.9          <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980201000         0.0000
55.33.39.139         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980379000         0.0000
34.74.232.232        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980551000         0.0000
218.150.12.33        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980717000         0.0000
186.141.170.222      <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.980920000         0.0000
33.121.138.255       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.981124000         0.0000
55.165.246.32        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.981323000         0.0000
242.186.173.129      <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.981513000         0.0000
33.119.92.171        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.981709000         0.0000
9.15.247.152         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.981921000         0.0000
154.129.20.170       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.982141000         0.0000
39.191.192.186       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.982343000         0.0000
118.15.120.126       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.982532000         0.0000
137.138.170.27       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      1.982743000         0.0000
… 1975 more conversation(s)
```

Packets (first 40 of 2024) (`tshark -n -r syn.pcap`):

```text
    1   0.000000 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.000028 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    3   0.028430 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.5.e.5.c.e.f.f.f.7.5 …
    4   0.028461 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.7.3.7.0.d.e.f.f.f.e.2 …
    5   0.072976 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.072996 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.278831 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.5.e.5.c.e.f.f.f.7.5 …
    8   0.278883 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.7.3.7.0.d.e.f.f.f.e.2 …
    9   0.529719 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.5.e.5.c.e.f.f.f.7.5 …
   10   0.529755 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.7.3.7.0.d.e.f.f.f.e.2 …
   11   0.730125 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::fcd0:57ff:fec5:e5d8 PTR, cache flush dgx-spark.local SRV, cac …
   12   0.730151 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::540e:2eff:fed0:737c PTR, cache flush dgx-spark.local SRV, cac …
   13   1.064908 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   14   1.064962 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.074160 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.074252 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   17   1.882298 fe80::fcd0:57ff:fec5:e5d8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::fcd0:57ff:fec5:e5d8 PTR, cache flush dgx-spark.local SRV, cac …
   18   1.882352 fe80::540e:2eff:fed0:737c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::540e:2eff:fed0:737c PTR, cache flush dgx-spark.local SRV, cac …
   19   1.978199 122.7.110.208 → 203.0.113.2  TCP 54 2769 → 80 [SYN] Seq=0 Win=512 Len=0
   20   1.978400 202.124.242.70 → 203.0.113.2  TCP 54 2770 → 80 [SYN] Seq=0 Win=512 Len=0
   21   1.978604 60.155.33.11 → 203.0.113.2  TCP 54 2771 → 80 [SYN] Seq=0 Win=512 Len=0
   22   1.978809  27.118.61.4 → 203.0.113.2  TCP 54 2772 → 80 [SYN] Seq=0 Win=512 Len=0
   23   1.979028 87.14.35.166 → 203.0.113.2  TCP 54 2773 → 80 [SYN] Seq=0 Win=512 Len=0
   24   1.979223 132.46.232.124 → 203.0.113.2  TCP 54 2774 → 80 [SYN] Seq=0 Win=512 Len=0
   25   1.979394 48.138.188.46 → 203.0.113.2  TCP 54 2775 → 80 [SYN] Seq=0 Win=512 Len=0
   26   1.979555 144.155.61.186 → 203.0.113.2  TCP 54 2776 → 80 [SYN] Seq=0 Win=512 Len=0
   27   1.979717 236.11.184.141 → 203.0.113.2  TCP 54 2777 → 80 [SYN] Seq=0 Win=512 Len=0
   28   1.979879 158.117.110.92 → 203.0.113.2  TCP 54 2778 → 80 [SYN] Seq=0 Win=512 Len=0
   29   1.980040 243.58.124.29 → 203.0.113.2  TCP 54 2779 → 80 [SYN] Seq=0 Win=512 Len=0
   30   1.980201  170.106.0.9 → 203.0.113.2  TCP 54 2780 → 80 [SYN] Seq=0 Win=512 Len=0
   31   1.980379 55.33.39.139 → 203.0.113.2  TCP 54 2781 → 80 [SYN] Seq=0 Win=512 Len=0
   32   1.980551 34.74.232.232 → 203.0.113.2  TCP 54 2782 → 80 [SYN] Seq=0 Win=512 Len=0
   33   1.980717 218.150.12.33 → 203.0.113.2  TCP 54 2783 → 80 [SYN] Seq=0 Win=512 Len=0
   34   1.980920 186.141.170.222 → 203.0.113.2  TCP 54 2784 → 80 [SYN] Seq=0 Win=512 Len=0
   35   1.981124 33.121.138.255 → 203.0.113.2  TCP 54 2785 → 80 [SYN] Seq=0 Win=512 Len=0
   36   1.981323 55.165.246.32 → 203.0.113.2  TCP 54 2786 → 80 [SYN] Seq=0 Win=512 Len=0
   37   1.981513 242.186.173.129 → 203.0.113.2  TCP 54 2787 → 80 [SYN] Seq=0 Win=512 Len=0
   38   1.981709 33.119.92.171 → 203.0.113.2  TCP 54 2788 → 80 [SYN] Seq=0 Win=512 Len=0
   39   1.981921 9.15.247.152 → 203.0.113.2  TCP 54 2789 → 80 [SYN] Seq=0 Win=512 Len=0
   40   1.982141 154.129.20.170 → 203.0.113.2  TCP 54 2790 → 80 [SYN] Seq=0 Win=512 Len=0
… 1984 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## syn.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.2 && tcp.dstport==80", "min": 1500, "claim": "spoofed SYN flood: >=1500 SYNs to the victim on port 80"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size_value==512 && ip.dst==203.0.113.2", "min": 1500, "claim": "every SYN carries hping3's default TCP window 512 and no TCP options"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2024 frames (1..40000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.2 && tcp.dstport==80' matches 2000 frame(s), expected 1500..∞ [claim: spoofed SYN flood: >=1500 SYNs to the victim on port 80]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size_value==512 && ip.dst==203.0.113.2' matches 2000 frame(s), expected 1500..∞ [claim: every SYN carries hping3's default TCP window 512 and no TCP options]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode syn"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/syn.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/syn.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> syn`
- **Environment:** `MODE=syn`, `PCAP=syn`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/syn.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py syn` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `3391d5dd5a98cdbb…` | same |
| [`hping3_driver.py`](../hping3_driver.py) | `1d07720e6bed393c…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 6 lines of [`syn.generator.log`](syn.generator.log)):

```text
+ hping3 -S -p 80 --rand-source -c 2000 -i u150 203.0.113.2

--- 203.0.113.2 hping statistic ---
2000 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
HPING 203.0.113.2 (eth0 203.0.113.2): S set, 40 headers + 0 data bytes
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> syn` with the copy as `<lab-dir>`. It regenerates `out/syn.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
