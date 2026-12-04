# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T13:32:45Z; regenerate with: cyberlab doc <lab> attack.pcap -->

An 8-second learning window with the direct victim-peer and victim-bystander streams, then repeated forged ARP replies binding the peer IP to the attacker MAC and relayed stream frames while the bystander keeps its direct exchange, then a quiet gap of at least 5 s and the attacker's own ARP announcement and ICMP probe.

| | |
|---|---|
| Mission | an ARP-poisoning MitM whose attacker host keeps sending after the first alert, beside a bystander that must stay untagged |
| Standards | [RFC 826](https://www.rfc-editor.org/rfc/rfc826), [CAPEC-94](https://capec.mitre.org/data/definitions/94.html), [T1557.002](https://attack.mitre.org/techniques/T1557/002/) |
| Lab | `arp-tag` |
| Origin | **lab capture** |
| Created | 2026-12-04T13:32:43Z |
| Frames | 539 (ether, pcap) |
| Duration | 32.659057 seconds (first packet 2026-12-04 13:32:04.532016 UTC) |
| Size | 36494 bytes |
| SHA-256 | `30a81ca5a64fcbb6730516963590da161da3d5f2d3c0e65eff954108ef3fc5fe` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `192.0.2.30`** (lab service `generator`, built from `generator-image/`) attacks **Victim `192.0.2.10`** (lab service `victim`, `python:3.12-slim`). Also: **Bystander `192.0.2.40`** (lab service `bystander`, `python:3.12-slim`); **Peer `192.0.2.20`** (lab service `peer`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>192.0.2.30<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>192.0.2.10<br/>service victim<br/>python:3.12-slim"]
    n2["Bystander<br/>192.0.2.40<br/>service bystander<br/>python:3.12-slim"]
    n3["Peer<br/>192.0.2.20<br/>service peer<br/>python:3.12-slim"]
    n4["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n1 -- "167 frames" --> n2
  n2 -- "166 frames" --> n1
  n1 -- "88 frames" --> n3
  n3 -- "87 frames" --> n1
  n0 -- "17 frames" --> n1
  n0 -- "6 frames" --> n4
  n1 -- "4 frames" --> n0
  n1 -- "2 frames" --> n4
  n3 -- "1 frame" --> n4
  n2 -- "1 frame" --> n4
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `192.0.2.30` | `02:00:00:00:00:30` | `generator` (built from `generator-image/`) | 23 | 4 | `Roles:` line in mechanism.md |
| Victim | `192.0.2.10` | `02:00:00:00:00:10` | `victim` (`python:3.12-slim`) | 261 | 270 | `Roles:` line in mechanism.md |
| Bystander | `192.0.2.40` | `02:00:00:00:00:40` | `bystander` (`python:3.12-slim`) | 167 | 167 | `Roles:` line in mechanism.md |
| Peer | `192.0.2.20` | `02:00:00:00:00:20` | `peer` (`python:3.12-slim`) | 88 | 88 | `Roles:` line in mechanism.md |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 10 | the address itself |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| Specification (RFC) | [RFC 826](https://www.rfc-editor.org/rfc/rfc826) | An Ethernet Address Resolution Protocol (RFC 826) |
| Attack pattern (CAPEC) | [CAPEC-94](https://capec.mitre.org/data/definitions/94.html) | Adversary in the Middle (AiTM) (CAPEC) |
| ATT&CK technique | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | Adversary-in-the-Middle: ARP Cache Poisoning (ATT&CK). |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** a copy of the `arp-binding-baseline` lab (security-rule-generator #95) with two additions: a bystander that streams UDP to the victim for the whole run with its own fixed MAC, and a quiet tail after which the attacker truthfully announces its own binding and repeats the harmless ICMP probe, in both modes.

## What it contains

- **Protocol:** UDP over port 5000, broadcast and unicast ARP, and a harmless ICMP probe.
- **Made for:** `montimage-projects/security-rule-generator` #96 host-tagging rules (`examples/2026-12-04-host-tagging/mmt-rules/300.mac_tag_frame_binding.xml`): a frame-binding detector stores the deviating MAC, and a tag property alerts on later frames from or to that MAC, ARP included, until the tag expires.
- **Mission scope:** one victim UDP receiver, one benign peer, one benign bystander and one attacker/generator on an internal TEST-NET Docker network; a direct baseline is learned before the attacker poisons the victim and peer caches and relays their stream, and the attacker host shows itself again after a quiet gap.

### Exchange

30 of 539 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>192.0.2.30
  participant p1 as Victim<br/>192.0.2.10
  participant p2 as Peer<br/>192.0.2.20
  participant p3 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p4 as Bystander<br/>192.0.2.40
  p2->>p3: [1] 0.000 s ARP Who has 192.0.2.10? Tell 192.0.2.20
  p1-->>p2: [2] 0.000 s ARP 192.0.2.10 is at 02:00:00:00:00:10
  p2->>p1: [3] 0.000 s UDP 60525 → 5000 Len=7
  p1-->>p2: [4] 0.000 s UDP 5000 → 60525 Len=11
  p4->>p3: [5] 0.197 s ARP Who has 192.0.2.10? Tell 192.0.2.40
  p1-->>p4: [6] 0.197 s ARP 192.0.2.10 is at 02:00:00:00:00:10
  p4->>p1: [7] 0.197 s UDP 48802 → 5000 Len=7
  p1-->>p4: [8] 0.197 s UDP 5000 → 48802 Len=11
  p2->>p1: [9] 0.200 s UDP 60525 → 5000 Len=7
  p1-->>p2: [10] 0.200 s UDP 5000 → 60525 Len=11
  p4->>p1: [11] 0.398 s UDP 48802 → 5000 Len=7
  p1-->>p4: [12] 0.398 s UDP 5000 → 48802 Len=11
  p2->>p1: [13] 0.401 s UDP 60525 → 5000 Len=7
  p1-->>p2: [14] 0.401 s UDP 5000 → 60525 Len=11
  p4->>p1: [15] 0.599 s UDP 48802 → 5000 Len=7
  p1-->>p4: [16] 0.599 s UDP 5000 → 48802 Len=11
  p2->>p1: [17] 0.601 s UDP 60525 → 5000 Len=7
  p1-->>p2: [18] 0.601 s UDP 5000 → 60525 Len=11
  p0->>p3: [19] 0.601 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p4->>p1: [20] 0.799 s UDP 48802 → 5000 Len=7
  p1-->>p4: [21] 0.799 s UDP 5000 → 48802 Len=11
  p2->>p1: [22] 0.801 s UDP 60525 → 5000 Len=7
  p1-->>p2: [23] 0.801 s UDP 5000 → 60525 Len=11
  p0->>p3: [24] 0.913 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p4->>p1: [25] 1.000 s UDP 48802 → 5000 Len=7
  p1-->>p4: [26] 1.000 s UDP 5000 → 48802 Len=11
  p2->>p1: [27] 1.002 s UDP 60525 → 5000 Len=7
  p1-->>p2: [28] 1.002 s UDP 5000 → 60525 Len=11
  p4->>p1: [29] 1.200 s UDP 48802 → 5000 Len=7
  p1-->>p4: [30] 1.200 s UDP 5000 → 48802 Len=11
  Note over p0,p1: 509 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32"]
  y-axis "frames"
  bar [45, 40, 44, 40, 48, 40, 43, 39, 41, 20, 20, 22, 20, 20, 29, 20, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 498
  "ARP" : 33
  "ICMP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:539 bytes:27846
  arp                                    frames:33 bytes:1386
    text                                 frames:12 bytes:504
  ip                                     frames:506 bytes:26460
    udp                                  frames:498 bytes:25988
      data                               frames:498 bytes:25988
    icmp                                 frames:8 bytes:472
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.40           <-> 192.0.2.10               163 8857 bytes     163 8205 bytes     326 17 kB         0.197268000        32.4618
192.0.2.20           <-> 192.0.2.10                86 4635 bytes      86 4291 bytes     172 8926 bytes     0.000026000        17.8453
192.0.2.30           <-> 192.0.2.10                 4 236 bytes       4 236 bytes       8 472 bytes     9.533319000        19.6549
```

Packets (first 40 of 539) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 02:00:00:00:00:20 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.20
    2   0.000014 02:00:00:00:00:10 → 02:00:00:00:00:20 ARP 42 192.0.2.10 is at 02:00:00:00:00:10
    3   0.000026   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
    4   0.000089   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
    5   0.197240 02:00:00:00:00:40 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.40
    6   0.197254 02:00:00:00:00:10 → 02:00:00:00:00:40 ARP 42 192.0.2.10 is at 02:00:00:00:00:10
    7   0.197268   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
    8   0.197309   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
    9   0.200235   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   10   0.200313   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   11   0.397743   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   12   0.397837   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   13   0.400589   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   14   0.400677   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   15   0.598840   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   16   0.598912   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   17   0.600917   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   18   0.600973   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   19   0.601152 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   20   0.799132   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   21   0.799218   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   22   0.801187   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   23   0.801263   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   24   0.913122 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   25   0.999521   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   26   0.999593   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   27   1.001501   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   28   1.001562   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   29   1.199796   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   30   1.199903   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   31   1.201763   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   32   1.201841   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   33   1.223987 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   34   1.400145   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   35   1.400236   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   36   1.402115   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
   37   1.402195   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 60525 Len=11
   38   1.600892   192.0.2.40 → 192.0.2.10   UDP 49 48802 → 5000 Len=7
   39   1.600950   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 48802 Len=11
   40   1.602360   192.0.2.20 → 192.0.2.10   UDP 49 60525 → 5000 Len=7
… 499 more
```

</details>

## Mechanism: an ARP-poisoning MitM, a bystander, and the attacker host after a quiet gap

**Who is who:** the `victim` is a UDP receiver at `192.0.2.10`; the `peer` is a benign streaming host at `192.0.2.20`; the `bystander` is a second benign streaming host at `192.0.2.40`; the `generator` is the attacker at `192.0.2.30`. Each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, peer `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`, bystander `02:00:00:00:00:40`.

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant B as Bystander benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: learning window, at least 8 s
  P->>V: direct UDP stream and acknowledgements
  B->>V: direct UDP stream and acknowledgements, whole run
  A->>V: harmless ICMP probe before the modes diverge
  Note over A: attack only
  loop every poison interval
    A->>V: forged ARP reply mapping peer IP to attacker MAC
    A->>P: forged ARP reply mapping victim IP to attacker MAC
  end
  loop poisoned exchange
    P->>A: UDP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: acknowledgement whose IP destination is peer
  end
  Note over A: both modes, after a quiet gap
  A->>V: truthful ARP announcement of its own binding and the ICMP probe
```

The lab is a copy of the `arp-binding-baseline` lab (security-rule-generator #95) with two additions. A bystander streams UDP to the victim for the whole run with its own fixed MAC; the attacker never poisons its binding, so its frames never touch the attacker MAC. After the relay ends the attacker waits `TAIL_SECONDS` (10 s), then announces its own binding and repeats the harmless ICMP probe, in both modes. The peer stops streaming after `STREAM_SECONDS` (20 s), so the poisoned stream ends before the tail and the attacker MAC is quiet for at least 5 s before it.

In attack mode the attacker sends targeted ARP replies every 0.7 s that bind the peer IP to the attacker MAC at the victim, and the victim IP to the attacker MAC at the peer, and relays the poisoned stream in userspace; forward-chain drops keep kernel forwarding out of the trace. The capture shares the victim's network namespace and keeps ARP, ICMP and the UDP stream from the four documented MACs only, which keeps Docker's startup frames out of the learning window.

### In this trace

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant B as Bystander benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: first 8 s, direct baseline only
  P->>V: UDP frame
  B->>V: UDP frame
  A->>V: harmless ICMP probe
  loop every poison interval after the window
    A->>V: forged reply peer IP is at attacker MAC
  end
  loop relayed stream
    A->>V: relayed peer frame with attacker Ethernet source
    V->>A: acknowledgement for peer IP
  end
  B->>V: direct UDP frames continue
  Note over A: quiet gap of at least 5 s
  A->>V: ARP announcement of its own binding, ICMP probe
```

The first 8 seconds hold the direct exchanges and no forged binding; after them the forged replies repeat and the relayed frames appear while the bystander keeps its direct exchange. After the poisoned stream ends and a quiet gap, the attacker's own announcement and probe close the trace: frames from the attacker MAC that are not themselves an attack.

### References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && udp.port == 5000 && ip.addr == 192.0.2.20", "min": 10, "endpoints": 2, "claim": "the first 8 seconds learn a direct victim-peer UDP baseline"},
  {"filter": "frame.time_relative < 8 && udp.port == 5000 && eth.src == 02:00:00:00:00:40", "min": 10, "claim": "the bystander streams to the victim inside the learning window"},
  {"filter": "frame.time_relative < 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30", "max": 0, "claim": "no IP-MAC binding deviation occurs in the first 8 seconds"},
  {"filter": "frame.time_relative < 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "max": 0, "claim": "no relayed peer-IP frame occurs in the first 8 seconds"},
  {"filter": "frame.time_relative >= 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30", "min": 5, "claim": "after the learning window the attacker keeps telling the victim the peer IP is at the attacker MAC (repeated poisoning)"},
  {"filter": "frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "min": 5, "claim": "after the learning window relayed peer-IP frames reach the victim from the attacker MAC"},
  {"filter": "udp.port == 5000 && eth.addr == 02:00:00:00:00:40", "after": "ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "min": 10, "endpoints": 2, "claim": "the bystander keeps its direct exchange with the victim while the relay runs"},
  {"filter": "ip.addr == 192.0.2.40 && eth.addr == 02:00:00:00:00:30", "max": 0, "claim": "no bystander frame passes through the attacker MAC"},
  {"filter": "eth.src == 02:00:00:00:00:30 && (icmp.type == 8 || (arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.30))", "after_filter": "udp.port == 5000 && eth.addr == 02:00:00:00:00:30", "after_min": 5, "min": 2, "claim": "after the last poisoned stream frame and a quiet gap of at least 5 s the attacker announces its own binding and probes the victim"},
  {"filter": "frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30 && ip.ttl < 64", "max": 0, "claim": "no relayed peer-IP frame is kernel-forwarded with a decremented TTL"},
  {"filter": "icmp.type == 5", "max": 0, "claim": "the kernel's ICMP redirect side effect is suppressed"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 539 frames (1..10000)
- PASS 'frame.time_relative < 8 && udp.port == 5000 && ip.addr == 192.0.2.20' matches 80 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2 [claim: the first 8 seconds learn a direct victim-peer UDP baseline]
- PASS 'frame.time_relative < 8 && udp.port == 5000 && eth.src == 02:00:00:00:00:40' matches 39 frame(s), expected 10..∞ [claim: the bystander streams to the victim inside the learning window]
- PASS 'frame.time_relative < 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no IP-MAC binding deviation occurs in the first 8 seconds]
- PASS 'frame.time_relative < 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no relayed peer-IP frame occurs in the first 8 seconds]
- PASS 'frame.time_relative >= 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30' matches 12 frame(s), expected 5..∞ [claim: after the learning window the attacker keeps telling the victim the peer IP is at the attacker MAC (repeated poisoning)]
- PASS 'frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30' matches 36 frame(s), expected 5..∞ [claim: after the learning window relayed peer-IP frames reach the victim from the attacker MAC]
- PASS 'udp.port == 5000 && eth.addr == 02:00:00:00:00:40' matches 226 frame(s), expected 10..∞; counted only after a frame matching 'ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30'; 2 distinct source(s), expected >= 2 [claim: the bystander keeps its direct exchange with the victim while the relay runs]
- PASS 'ip.addr == 192.0.2.40 && eth.addr == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no bystander frame passes through the attacker MAC]
- PASS 'eth.src == 02:00:00:00:00:30 && (icmp.type == 8 || (arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.30))' matches 5 frame(s), expected 2..∞; counted only after the last frame matching 'udp.port == 5000 && eth.addr == 02:00:00:00:00:30', 5.0..∞ s later [claim: after the last poisoned stream frame and a quiet gap of at least 5 s the attacker announces its own binding and probes the victim]
- PASS 'frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30 && ip.ttl < 64' matches 0 frame(s), expected 0..0 [claim: no relayed peer-IP frame is kernel-forwarded with a decremented TTL]
- PASS 'icmp.type == 5' matches 0 frame(s), expected 0..0 [claim: the kernel's ICMP redirect side effect is suppressed]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 13 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| bystander | `python:3.12-slim` | `python /lab/udp_echo.py peer` |
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap ( arp or icmp or udp port 5000 ) and ( ether src 02:00:00:00:00:10 or ether src 02:00:00:00:00:20 or ether src 02:00:00:00:00:30 or ether src 02:00:00:00:00:40 )` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/arp_mitm.py attack` |
| peer | `python:3.12-slim` | `python /lab/udp_echo.py peer` |
| victim | `python:3.12-slim` | `python /lab/udp_echo.py victim` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-arp-tag-generator:latest` | `sha256:2b424b907e94` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:2dfcb122f1c2` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.10.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`arp_mitm.py`](../arp_mitm.py) | `e66045083603c17d…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `45c33fe4ae1766d9…` | same |
| [`udp_echo.py`](../udp_echo.py) | `17a2fa6dd9add96d…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91f1b24e2813fb34…` | same |

Generator output (last 2 lines of [`attack.generator.log`](attack.generator.log)):

```text
attack: direct exchange for 8s before poisoning
attack: relayed 36 peer-to-victim, 34 victim-to-peer
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`arp-tag`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
