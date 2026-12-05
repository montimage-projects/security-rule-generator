# metasploit.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:26:00Z; regenerate with: cyberlab doc <lab> metasploit.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:25:59Z |
| Frames | 1624 (ether, pcap) |
| Duration | 4.992006 seconds (first packet 2026-12-05 21:25:42.017729 UTC) |
| Size | 117344 bytes |
| SHA-256 | `1d49f12cb329265c7ab3a2b7896d60d21137bc8b4f93884a4b5fa173bc354210` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `140.111.139.239`** talks to **Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1602 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>140.111.139.239"]
    n1["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::2c2b:97ff:fe6c:d609"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::4c62:64ff:fe9a:e5d9"]
    n5["Other (no lab container had it: spoofed or outside the lab)<br/>143.207.62.75"]
    others["1598 other address(es)"]
  end
  others -- "1598 frames" --> n1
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
| Client | `140.111.139.239` | `d6:43:ff:84:70:5b` | — | 1 | 0 | inferred from the trace |
| Server | `203.0.113.2` | — | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 0 | 1600 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::2c2b:97ff:fe6c:d609` | `2e:2b:97:6c:d6:09` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::4c62:64ff:fe9a:e5d9` | `4e:62:64:9a:e5:d9` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `143.207.62.75` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `193.214.238.103` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `70.130.221.208` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `70.30.190.240` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `178.46.161.101` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `69.82.59.102` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `63.57.87.177` | `d6:43:ff:84:70:5b` | — | 1 | 0 | Docker, while the lab ran |
| … | 1592 more address(es) | | | 1592 | 0 | |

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

30 of 1624 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>140.111.139.239
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;2c2b#58;97ff#58;fe6c#58;d609
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;4c62#58;64ff#58;fe9a#58;e5d9
  participant p5 as Other (no lab container had it: spoofed or outside the lab)<br/>143.207.62.75
  participant px as 10 other addresses
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.098 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.127 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.348 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.598 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [6] 0.798 s MDNS Standard query response 0x0000 TXT, cache flush AAAA…
  p4->>p3: [7] 0.896 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [8] 0.995 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [10] 1.024 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [11] 1.244 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.276 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [13] 1.495 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [14] 1.695 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [15] 1.897 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [16] 1.947 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [17] 2.172 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [18] 2.844 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 2.892 s TCP 51162 → 80 [SYN]
  p5->>p1: [20] 2.892 s TCP 1752 → 80 [SYN]
  px->>p1: [21] 2.893 s TCP 10076 → 80 [SYN]
  px->>p1: [22] 2.893 s TCP 64046 → 80 [SYN]
  px->>p1: [23] 2.894 s TCP 60489 → 80 [SYN]
  px->>p1: [24] 2.894 s TCP 12977 → 80 [SYN]
  px->>p1: [25] 2.894 s TCP 54600 → 80 [SYN]
  px->>p1: [26] 2.895 s TCP 42594 → 80 [SYN]
  px->>p1: [27] 2.895 s TCP 27630 → 80 [SYN]
  px->>p1: [28] 2.895 s TCP 55744 → 80 [SYN]
  px->>p1: [29] 2.896 s TCP 44625 → 80 [SYN]
  px->>p1: [30] 2.896 s TCP 57944 → 80 [SYN]
  Note over p0,p1: 1594 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [3, 1, 1, 1, 3, 1, 2, 1, 1, 2, 1, 0, 0, 0, 218, 452, 381, 373, 179, 1, 1, 1, 0, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 1600
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1624 bytes:91336
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:1600 bytes:86400
    tcp                                  frames:1600 bytes:86400
```

IPv4 conversations (1600, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
140.111.139.239      <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.891957000         0.0000
143.207.62.75        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.892409000         0.0000
193.214.238.103      <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.892789000         0.0000
70.130.221.208       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.893158000         0.0000
70.30.190.240        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.893514000         0.0000
178.46.161.101       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.893990000         0.0000
69.82.59.102         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.894349000         0.0000
63.57.87.177         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.894716000         0.0000
164.97.117.189       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.895069000         0.0000
215.72.49.219        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.895417000         0.0000
149.117.78.156       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.895764000         0.0000
83.248.186.49        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.896108000         0.0000
38.202.249.96        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.896458000         0.0000
82.109.3.88          <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.896908000         0.0000
172.162.38.72        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.897298000         0.0000
94.229.229.100       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.897658000         0.0000
19.9.70.179          <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.898010000         0.0000
63.140.71.189        <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.898363000         0.0000
186.228.127.130      <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.898716000         0.0000
122.1.27.37          <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.899067000         0.0000
160.60.189.243       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.899416000         0.0000
142.143.176.12       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.899764000         0.0000
140.212.30.247       <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.900113000         0.0000
82.24.189.75         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.900463000         0.0000
31.163.0.242         <-> 203.0.113.2                0 0 bytes         1 54 bytes        1 54 bytes      2.900819000         0.0000
… 1575 more conversation(s)
```

Packets (first 40 of 1624) (`tshark -n -r metasploit.pcap`):

```text
    1   0.000000 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.097537 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.0.6.d.c.6.e.f.f.f.7.9 …
    3   0.126871 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.347709 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.0.6.d.c.6.e.f.f.f.7.9 …
    5   0.597908 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.0.6.d.c.6.e.f.f.f.7.9 …
    6   0.798264 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::2c2b:97ff:fe6c:d609 PTR, cache flush dgx-spark.local SRV, cac …
    7   0.895538 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    8   0.994633 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 9.d.5.e.a.9.e.f.f.f.4.6.2.6.c.4.0.0.0.0.0.0.0.0.0.0.0.0.0. …
    9   0.999822 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   10   1.023804 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   11   1.244193 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 9.d.5.e.a.9.e.f.f.f.4.6.2.6.c.4.0.0.0.0.0.0.0.0.0.0.0.0.0. …
   12   1.276426 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   13   1.494945 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 9.d.5.e.a.9.e.f.f.f.4.6.2.6.c.4.0.0.0.0.0.0.0.0.0.0.0.0.0. …
   14   1.695216 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::4c62:64ff:fe9a:e5d9 PTR, cache flush dgx-spark.local SRV, cac …
   15   1.897042 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.947475 fe80::2c2b:97ff:fe6c:d609 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::2c2b:97ff:fe6c:d609 PTR, cache flush dgx-spark.local SRV, cac …
   17   2.172083 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   18   2.843577 fe80::4c62:64ff:fe9a:e5d9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::4c62:64ff:fe9a:e5d9 PTR, cache flush dgx-spark.local SRV, cac …
   19   2.891957 140.111.139.239 → 203.0.113.2  TCP 54 51162 → 80 [SYN] Seq=0 Win=683 Len=0
   20   2.892409 143.207.62.75 → 203.0.113.2  TCP 54 1752 → 80 [SYN] Seq=0 Win=3978 Len=0
   21   2.892789 193.214.238.103 → 203.0.113.2  TCP 54 10076 → 80 [SYN] Seq=0 Win=2348 Len=0
   22   2.893158 70.130.221.208 → 203.0.113.2  TCP 54 64046 → 80 [SYN] Seq=0 Win=1004 Len=0
   23   2.893514 70.30.190.240 → 203.0.113.2  TCP 54 60489 → 80 [SYN] Seq=0 Win=461 Len=0
   24   2.893990 178.46.161.101 → 203.0.113.2  TCP 54 12977 → 80 [SYN] Seq=0 Win=54 Len=0
   25   2.894349 69.82.59.102 → 203.0.113.2  TCP 54 54600 → 80 [SYN] Seq=0 Win=50 Len=0
   26   2.894716 63.57.87.177 → 203.0.113.2  TCP 54 42594 → 80 [SYN] Seq=0 Win=3437 Len=0
   27   2.895069 164.97.117.189 → 203.0.113.2  TCP 54 27630 → 80 [SYN] Seq=0 Win=811 Len=0
   28   2.895417 215.72.49.219 → 203.0.113.2  TCP 54 55744 → 80 [SYN] Seq=0 Win=1179 Len=0
   29   2.895764 149.117.78.156 → 203.0.113.2  TCP 54 44625 → 80 [SYN] Seq=0 Win=3208 Len=0
   30   2.896108 83.248.186.49 → 203.0.113.2  TCP 54 57944 → 80 [SYN] Seq=0 Win=440 Len=0
   31   2.896458 38.202.249.96 → 203.0.113.2  TCP 54 48148 → 80 [SYN] Seq=0 Win=1793 Len=0
   32   2.896908  82.109.3.88 → 203.0.113.2  TCP 54 44468 → 80 [SYN] Seq=0 Win=1342 Len=0
   33   2.897298 172.162.38.72 → 203.0.113.2  TCP 54 32226 → 80 [SYN] Seq=0 Win=3634 Len=0
   34   2.897658 94.229.229.100 → 203.0.113.2  TCP 54 36231 → 80 [SYN] Seq=0 Win=3086 Len=0
   35   2.898010  19.9.70.179 → 203.0.113.2  TCP 54 12182 → 80 [SYN] Seq=0 Win=1157 Len=0
   36   2.898363 63.140.71.189 → 203.0.113.2  TCP 54 41134 → 80 [SYN] Seq=0 Win=307 Len=0
   37   2.898716 186.228.127.130 → 203.0.113.2  TCP 54 29342 → 80 [SYN] Seq=0 Win=1969 Len=0
   38   2.899067  122.1.27.37 → 203.0.113.2  TCP 54 53190 → 80 [SYN] Seq=0 Win=467 Len=0
   39   2.899416 160.60.189.243 → 203.0.113.2  TCP 54 55434 → 80 [SYN] Seq=0 Win=1453 Len=0
   40   2.899764 142.143.176.12 → 203.0.113.2  TCP 54 63859 → 80 [SYN] Seq=0 Win=4095 Len=0
… 1584 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## metasploit.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.2 && tcp.dstport==80", "min": 1200, "claim": "Metasploit SYN flood: >=1200 SYNs"},
  {"filter": "tcp.flags.syn==1 && tcp.window_size_value>4096", "max": 0, "claim": "every SYN uses a small window 1-4096 (never >4096), unlike modern clients"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1624 frames (1..40000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==203.0.113.2 && tcp.dstport==80' matches 1600 frame(s), expected 1200..∞ [claim: Metasploit SYN flood: >=1200 SYNs]
- PASS 'tcp.flags.syn==1 && tcp.window_size_value>4096' matches 0 frame(s), expected 0..0 [claim: every SYN uses a small window 1-4096 (never >4096), unlike modern clients]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode metasploit"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/metasploit.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/metasploit.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> metasploit`
- **Environment:** `MODE=metasploit`, `PCAP=metasploit`, `CYBERLAB_TIMEOUT=150`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/metasploit.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py metasploit` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `1b81b218d0a30d81…` | same |
| [`hping3_driver.py`](../hping3_driver.py) | `a18b955a1cb8dcad…` | same |
| [`loic_udp.py`](../loic_udp.py) | `391d6339fe8123cd…` | same |
| [`msf_synflood.py`](../msf_synflood.py) | `d06a0f76790951c5…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 2 lines of [`metasploit.generator.log`](metasploit.generator.log)):

```text
+ python3 /lab/msf_synflood.py 203.0.113.2
msf synflood sent 1600
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> metasploit` with the copy as `<lab-dir>`. It regenerates `out/metasploit.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
