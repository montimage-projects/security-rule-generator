# dns.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:25:12Z; regenerate with: cyberlab doc <lab> dns.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:25:11Z |
| Frames | 1624 (ether, pcap) |
| Duration | 3.930197 seconds (first packet 2026-12-05 21:24:53.633750 UTC) |
| Size | 142944 bytes |
| SHA-256 | `20b19a47a99bbfc93e77e7b9b41e884aa544c9ae1394e5ed8f6fdba079884211` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.9`** talks to **Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.9"]
    n1["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::c44f:deff:feb7:f2d8"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::14bc:39ff:fe66:92d3"]
  end
  n0 -- "1600 frames" --> n1
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.9` | `86:57:ff:99:59:1a` | — | 1600 | 0 | inferred from the trace |
| Server | `203.0.113.2` | — | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 0 | 1600 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::c44f:deff:feb7:f2d8` | `c6:4f:de:b7:f2:d8` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::14bc:39ff:fe66:92d3` | `16:bc:39:66:92:d3` | — | 12 | 0 | Docker, while the lab ran |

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
  participant p0 as Client<br/>203.0.113.9
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;c44f#58;deff#58;feb7#58;f2d8
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;14bc#58;39ff#58;fe66#58;92d3
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.020 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [3] 0.021 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.065 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [5] 0.085 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [6] 0.086 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [7] 0.272 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.336 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.523 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.587 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.722 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.787 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [14] 1.065 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.092 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.156 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.794 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.859 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 2.548 s DNS Standard query 0x0009 A google.com
  p0->>p1: [20] 2.549 s DNS Standard query 0x000a A google.com
  p0->>p1: [21] 2.550 s DNS Standard query 0x000b A google.com
  p0->>p1: [22] 2.550 s DNS Standard query 0x000c A google.com
  p0->>p1: [23] 2.551 s DNS Standard query 0x000d A google.com
  p0->>p1: [24] 2.551 s DNS Standard query 0x000e A google.com
  p0->>p1: [25] 2.551 s DNS Standard query 0x000f A google.com
  p0->>p1: [26] 2.552 s DNS Standard query 0x0010 A google.com
  p0->>p1: [27] 2.552 s DNS Standard query 0x0011 A google.com
  p0->>p1: [28] 2.552 s DNS Standard query 0x0012 A google.com
  p0->>p1: [29] 2.553 s DNS Standard query 0x0013 A google.com
  p0->>p1: [30] 2.553 s DNS Standard query 0x0014 A google.com
  Note over p0,p1: 1594 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8"]
  y-axis "frames"
  bar [6, 2, 2, 2, 0, 4, 0, 0, 1, 1, 0, 0, 105, 393, 382, 408, 316, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 1600
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1624 bytes:116936
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:1600 bytes:112000
    udp                                  frames:1600 bytes:112000
      dns                                frames:1600 bytes:112000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.9          <-> 203.0.113.2                0 0 bytes      1600 112 kB       1600 112 kB        2.548433000         0.8069
```

Packets (first 40 of 1624) (`tshark -n -r dns.pcap`):

```text
    1   0.000000 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.020212 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    3   0.021471 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.2.f.7.b.e.f.f.f.e.d …
    4   0.064945 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    5   0.085119 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    6   0.086235 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.d.2.9.6.6.e.f.f.f.9.3 …
    7   0.271647 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.2.f.7.b.e.f.f.f.e.d …
    8   0.335971 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.d.2.9.6.6.e.f.f.f.9.3 …
    9   0.522641 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.d.2.f.7.b.e.f.f.f.e.d …
   10   0.586948 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.d.2.9.6.6.e.f.f.f.9.3 …
   11   0.722154 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c44f:deff:feb7:f2d8 PTR, cache flush dgx-spark.local SRV, cac …
   12   0.787306 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::14bc:39ff:fe66:92d3 PTR, cache flush dgx-spark.local SRV, cac …
   13   1.000125 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   14   1.064854 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.092095 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   16   1.156195 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.793643 fe80::c44f:deff:feb7:f2d8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c44f:deff:feb7:f2d8 PTR, cache flush dgx-spark.local SRV, cac …
   18   1.858643 fe80::14bc:39ff:fe66:92d3 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::14bc:39ff:fe66:92d3 PTR, cache flush dgx-spark.local SRV, cac …
   19   2.548433  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0009 A google.com
   20   2.549239  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000a A google.com
   21   2.549622  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000b A google.com
   22   2.550086  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000c A google.com
   23   2.550516  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000d A google.com
   24   2.550842  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000e A google.com
   25   2.551178  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x000f A google.com
   26   2.551544  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0010 A google.com
   27   2.551929  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0011 A google.com
   28   2.552388  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0012 A google.com
   29   2.552827  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0013 A google.com
   30   2.553466  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0014 A google.com
   31   2.553900  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0015 A google.com
   32   2.554210  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0016 A google.com
   33   2.554502  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0017 A google.com
   34   2.554800  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0018 A google.com
   35   2.555208  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x0019 A google.com
   36   2.555758  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x001a A google.com
   37   2.556354  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x001b A google.com
   38   2.556974  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x001c A google.com
   39   2.557360  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x001d A google.com
   40   2.557769  203.0.113.9 → 203.0.113.2  DNS 70 Standard query 0x001e A google.com
… 1584 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## dns.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "dns.qry.name==\"google.com\" && dns.flags.response==0 && ip.dst==203.0.113.2", "min": 1200, "claim": "dnsdrdos: >=1200 DNS A queries for google.com to the resolver"},
  {"filter": "ip.src==203.0.113.9", "min": 1200, "claim": "the queries are spoofed from the victim stand-in 203.0.113.9"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1624 frames (1..40000)
- PASS 'dns.qry.name=="google.com" && dns.flags.response==0 && ip.dst==203.0.113.2' matches 1600 frame(s), expected 1200..∞ [claim: dnsdrdos: >=1200 DNS A queries for google.com to the resolver]
- PASS 'ip.src==203.0.113.9' matches 1600 frame(s), expected 1200..∞ [claim: the queries are spoofed from the victim stand-in 203.0.113.9]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dns"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dns.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/dns.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> dns`
- **Environment:** `MODE=dns`, `PCAP=dns`, `CYBERLAB_TIMEOUT=150`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dns.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py dns` |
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

Generator output (last 1 lines of [`dns.generator.log`](dns.generator.log)):

```text
+ sh -c for i in $(seq 1 1600); do dnsdrdos -f /tmp/ns.lst -s 203.0.113.9 -d google.com. -l 1 >/dev/null 2>&1; done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dns` with the copy as `<lab-dir>`. It regenerates `out/dns.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
