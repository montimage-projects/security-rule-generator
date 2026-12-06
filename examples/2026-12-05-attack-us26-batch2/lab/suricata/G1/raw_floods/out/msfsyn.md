# msfsyn.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:48Z; regenerate with: cyberlab doc <lab> msfsyn.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:51:47Z |
| Frames | 324 (ether, pcap) |
| Duration | 4.413768 seconds (first packet 2026-12-05 20:51:29.536878 UTC) |
| Size | 26344 bytes |
| SHA-256 | `eae432ea34a5e8845fe15638307f1de9bceea3ffe09a8fa24c4743bce57cb67e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `18.169.134.96`** talks to **Server `198.51.100.2`** (lab service `victim`, `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 302 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>18.169.134.96"]
    n1["Server<br/>198.51.100.2<br/>service victim<br/>nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::84aa:efff:fe39:2df2"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::7439:dcff:fe46:853"]
    n5["Other (no lab container had it: spoofed or outside the lab)<br/>96.78.193.81"]
    others["298 other address(es)"]
  end
  others -- "298 frames" --> n1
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
| Client | `18.169.134.96` | `46:61:77:8f:d5:14` | — | 1 | 0 | inferred from the trace |
| Server | `198.51.100.2` | — | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 0 | 300 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::84aa:efff:fe39:2df2` | `86:aa:ef:39:2d:f2` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::7439:dcff:fe46:853` | `76:39:dc:46:08:53` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `96.78.193.81` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `104.125.6.200` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `204.212.216.15` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `15.59.8.143` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `95.253.58.214` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `55.191.191.149` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `205.125.14.193` | `46:61:77:8f:d5:14` | — | 1 | 0 | Docker, while the lab ran |
| … | 292 more address(es) | | | 292 | 0 | |

_One address was not recorded and is taken as the main peer of the other. A `Roles:` line at the top of this trace's section in `mechanism.md` names it for certain._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Direct Network Flood |
| ATT&CK technique | [T1498.002](https://attack.mitre.org/techniques/T1498/002/) | Reflection Amplification (Fraggle/Smurf payloads) |
| ATT&CK technique | [T1499.001](https://attack.mitre.org/techniques/T1499/001/) | OS Exhaustion Flood (SYN, LAND) |
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Service Exhaustion Flood (SYN-ACK, RST) (all chosen by description) |
| Weakness (CWE) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | — |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding. |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** hping3 (antirez, debian bullseye pkg 3.a2.ds2) flood modes at ~333 pps for ~1 s bursts; LAND via hping3 -a victim -s 80 -k -p 80 -S victim; capture-safe rates so tcpdump drops nothing. No real botnet, no external egress; target is the lab victim only.

## What it contains

- **Protocol:** raw TCP/UDP/ICMP over IPv4; HTTP/1.1 cleartext for the benign client.
- **Made for:** montimage-projects/security-rule-generator Suricata rules; test_rule.sh --attack/--benign + suricata.sh probe.
- **Mission scope:** hping3-driven TCP SYN / SYN-ACK / RST floods, UDP floods (port 80 and chargen/19), ICMP echo (Smurf payload) and the LAND attack (src==dst) against one internal nginx victim on a TEST-NET /27; for Impact DoS detection rules (T1498.001, T1498.002, T1499.001, T1499.002).

### Exchange

30 of 324 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>18.169.134.96
  participant p1 as Server<br/>198.51.100.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;84aa#58;efff#58;fe39#58;2df2
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;7439#58;dcff#58;fe46#58;853
  participant p5 as Other (no lab container had it: spoofed or outside the lab)<br/>96.78.193.81
  participant px as 11 other addresses
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.055 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.066 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.305 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.503 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.515 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.556 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.754 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.757 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [11] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [12] 1.005 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [13] 1.170 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [14] 1.205 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [15] 1.449 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.619 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.862 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.142 s TCP 2596 → 80 [SYN]
  p5->>p1: [19] 2.145 s TCP 2597 → 80 [SYN]
  px->>p1: [20] 2.148 s TCP 2598 → 80 [SYN]
  px->>p1: [21] 2.151 s TCP 2599 → 80 [SYN]
  px->>p1: [22] 2.154 s TCP 2600 → 80 [SYN]
  px->>p1: [23] 2.157 s TCP 2601 → 80 [SYN]
  px->>p1: [24] 2.160 s TCP 2602 → 80 [SYN]
  px->>p1: [25] 2.164 s TCP 2603 → 80 [SYN]
  px->>p1: [26] 2.167 s TCP 2604 → 80 [SYN]
  px->>p1: [27] 2.170 s TCP 2605 → 80 [SYN]
  px->>p1: [28] 2.173 s TCP 2606 → 80 [SYN]
  px->>p1: [29] 2.176 s TCP 2607 → 80 [SYN]
  px->>p1: [30] 2.179 s TCP 2608 → 80 [SYN]
  Note over p0,p1: 294 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4"]
  y-axis "frames"
  bar [3, 1, 4, 2, 0, 3, 1, 1, 1, 1, 19, 67, 65, 65, 65, 21, 1, 1, 1, 1, 0, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 300
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:324 bytes:21136
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:300 bytes:16200
    tcp                                  frames:300 bytes:16200
```

IPv4 conversations (300, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
18.169.134.96        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.142036000         0.0000
96.78.193.81         <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.145120000         0.0000
104.125.6.200        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.148201000         0.0000
204.212.216.15       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.151261000         0.0000
15.59.8.143          <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.154311000         0.0000
95.253.58.214        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.157380000         0.0000
55.191.191.149       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.160457000         0.0000
205.125.14.193       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.163535000         0.0000
254.100.59.205       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.166609000         0.0000
3.53.91.210          <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.169668000         0.0000
154.191.112.3        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.172708000         0.0000
158.216.81.144       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.175763000         0.0000
62.42.85.14          <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.178806000         0.0000
202.140.196.121      <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.181853000         0.0000
207.253.84.119       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.184912000         0.0000
47.121.187.107       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.187958000         0.0000
115.189.124.104      <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.191004000         0.0000
66.73.88.234         <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.194076000         0.0000
9.222.212.67         <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.197165000         0.0000
185.95.140.78        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.200242000         0.0000
214.148.58.50        <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.203302000         0.0000
251.50.166.215       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.206348000         0.0000
1.222.20.204         <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.209394000         0.0000
254.249.152.14       <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.212430000         0.0000
166.7.62.7           <-> 198.51.100.2               0 0 bytes         1 54 bytes        1 54 bytes      2.215463000         0.0000
… 275 more conversation(s)
```

Packets (first 40 of 324) (`tshark -n -r msfsyn.pcap`):

```text
    1   0.000000 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.055160 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 2.f.d.2.9.3.e.f.f.f.f.e …
    3   0.066406 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.304970 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 2.f.d.2.9.3.e.f.f.f.f.e …
    5   0.448277 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.502593 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.5.8.0.6.4.e.f.f.f.c.d. …
    7   0.514909 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.556464 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 2.f.d.2.9.3.e.f.f.f.f.e …
    9   0.753609 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.5.8.0.6.4.e.f.f.f.c.d. …
   10   0.756971 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::84aa:efff:fe39:2df2 PTR, cache flush dgx-spark.local SRV, cac …
   11   1.000573 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   12   1.004773 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.5.8.0.6.4.e.f.f.f.c.d. …
   13   1.169833 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   14   1.205041 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::7439:dcff:fe46:853 PTR, cache flush dgx-spark.local SRV, cache …
   15   1.449338 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.618845 fe80::7439:dcff:fe46:853 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.861611 fe80::84aa:efff:fe39:2df2 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::84aa:efff:fe39:2df2 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.142036 18.169.134.96 → 198.51.100.2 TCP 54 2596 → 80 [SYN] Seq=0 Win=512 Len=0
   19   2.145120 96.78.193.81 → 198.51.100.2 TCP 54 2597 → 80 [SYN] Seq=0 Win=512 Len=0
   20   2.148201 104.125.6.200 → 198.51.100.2 TCP 54 2598 → 80 [SYN] Seq=0 Win=512 Len=0
   21   2.151261 204.212.216.15 → 198.51.100.2 TCP 54 2599 → 80 [SYN] Seq=0 Win=512 Len=0
   22   2.154311  15.59.8.143 → 198.51.100.2 TCP 54 2600 → 80 [SYN] Seq=0 Win=512 Len=0
   23   2.157380 95.253.58.214 → 198.51.100.2 TCP 54 2601 → 80 [SYN] Seq=0 Win=512 Len=0
   24   2.160457 55.191.191.149 → 198.51.100.2 TCP 54 2602 → 80 [SYN] Seq=0 Win=512 Len=0
   25   2.163535 205.125.14.193 → 198.51.100.2 TCP 54 2603 → 80 [SYN] Seq=0 Win=512 Len=0
   26   2.166609 254.100.59.205 → 198.51.100.2 TCP 54 2604 → 80 [SYN] Seq=0 Win=512 Len=0
   27   2.169668  3.53.91.210 → 198.51.100.2 TCP 54 2605 → 80 [SYN] Seq=0 Win=512 Len=0
   28   2.172708 154.191.112.3 → 198.51.100.2 TCP 54 2606 → 80 [SYN] Seq=0 Win=512 Len=0
   29   2.175763 158.216.81.144 → 198.51.100.2 TCP 54 2607 → 80 [SYN] Seq=0 Win=512 Len=0
   30   2.178806  62.42.85.14 → 198.51.100.2 TCP 54 2608 → 80 [SYN] Seq=0 Win=512 Len=0
   31   2.181853 202.140.196.121 → 198.51.100.2 TCP 54 2609 → 80 [SYN] Seq=0 Win=512 Len=0
   32   2.184912 207.253.84.119 → 198.51.100.2 TCP 54 2610 → 80 [SYN] Seq=0 Win=512 Len=0
   33   2.187958 47.121.187.107 → 198.51.100.2 TCP 54 2611 → 80 [SYN] Seq=0 Win=512 Len=0
   34   2.191004 115.189.124.104 → 198.51.100.2 TCP 54 2612 → 80 [SYN] Seq=0 Win=512 Len=0
   35   2.194076 66.73.88.234 → 198.51.100.2 TCP 54 2613 → 80 [SYN] Seq=0 Win=512 Len=0
   36   2.197165 9.222.212.67 → 198.51.100.2 TCP 54 2614 → 80 [SYN] Seq=0 Win=512 Len=0
   37   2.200242 185.95.140.78 → 198.51.100.2 TCP 54 2615 → 80 [SYN] Seq=0 Win=512 Len=0
   38   2.203302 214.148.58.50 → 198.51.100.2 TCP 54 2616 → 80 [SYN] Seq=0 Win=512 Len=0
   39   2.206348 251.50.166.215 → 198.51.100.2 TCP 54 2617 → 80 [SYN] Seq=0 Win=512 Len=0
   40   2.209394 1.222.20.204 → 198.51.100.2 TCP 54 2618 → 80 [SYN] Seq=0 Win=512 Len=0
… 284 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## msfsyn.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80", "min": 250, "claim": "a spoofed-source SYN flood (Metasploit-style) of >=250 SYNs"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2", "distinct": "ip.src", "min": 20, "claim": "many distinct spoofed source addresses"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 324 frames (1..20000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80' matches 300 frame(s), expected 250..∞ [claim: a spoofed-source SYN flood (Metasploit-style) of >=250 SYNs]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2' matches 300 frame(s) with 300 distinct ip.src value(s), expected 20..∞ [claim: many distinct spoofed source addresses]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode msfsyn"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/msfsyn.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/msfsyn.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> msfsyn`
- **Environment:** `MODE=msfsyn`, `PCAP=msfsyn`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/msfsyn.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh msfsyn 198.51.100.2` |
| sink | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | `python /lab/sink.py` (network of `service:victim`) |
| victim | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `g1suri-dosgen:test` | `sha256:981c0f2a0db8` | — | linux/arm64 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `a2a077bf1d7a8902…` | same |
| [`flood_driver.sh`](../flood_driver.sh) | `1435c66c641d4704…` | same |
| [`sink.py`](../sink.py) | `8c13b8c78145dfc1…` | same |

Generator output (last 6 lines of [`msfsyn.generator.log`](msfsyn.generator.log)):

```text

--- 198.51.100.2 hping statistic ---
300 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
HPING 198.51.100.2 (eth0 198.51.100.2): S set, 40 headers + 0 data bytes
flood_driver mode=msfsyn done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> msfsyn` with the copy as `<lab-dir>`. It regenerates `out/msfsyn.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
