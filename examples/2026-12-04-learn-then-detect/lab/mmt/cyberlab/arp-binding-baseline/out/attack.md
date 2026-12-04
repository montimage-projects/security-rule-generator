# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:15:44Z; regenerate with: cyberlab doc <lab> attack.pcap -->

An 8-second learning window with a direct victim-peer UDP baseline and no IP-MAC binding deviation, followed by forged ARP replies binding the peer IP to the attacker MAC and relayed stream frames.

| | |
|---|---|
| Mission | baseline learning window followed by an IP-MAC binding deviation |
| Standards | [RFC 826](https://www.rfc-editor.org/rfc/rfc826), [CAPEC-94](https://capec.mitre.org/data/definitions/94.html), [T1557.002](https://attack.mitre.org/techniques/T1557/002/) |
| Lab | `arp-binding-baseline` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:15:42Z |
| Frames | 200 (ether, pcap) |
| Duration | 19.794989 seconds (first packet 2026-12-04 11:15:08.041889 UTC) |
| Size | 13422 bytes |
| SHA-256 | `598f80603bce0543bf6cb4f63c4e3f3d9596a34fc0c8263a513f2b4e5e88995f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `192.0.2.30`** (lab service `generator`, built from `generator-image/`) attacks **Victim `192.0.2.10`** (lab service `victim`, `python:3.12-slim`). Also: **Peer `192.0.2.20`** (lab service `peer`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>192.0.2.30<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>192.0.2.10<br/>service victim<br/>python:3.12-slim"]
    n2["Peer<br/>192.0.2.20<br/>service peer<br/>python:3.12-slim"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n2 -- "92 frames" --> n1
  n1 -- "87 frames" --> n2
  n0 -- "14 frames" --> n1
  n0 -- "3 frames" --> n3
  n1 -- "2 frames" --> n0
  n2 -- "1 frame" --> n3
  n1 -- "1 frame" --> n3
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `192.0.2.30` | `02:00:00:00:00:30` | `generator` (built from `generator-image/`) | 17 | 2 | `Roles:` line in mechanism.md |
| Victim | `192.0.2.10` | `02:00:00:00:00:10` | `victim` (`python:3.12-slim`) | 90 | 106 | `Roles:` line in mechanism.md |
| Peer | `192.0.2.20` | `02:00:00:00:00:20` | `peer` (`python:3.12-slim`) | 93 | 87 | `Roles:` line in mechanism.md |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 5 | the address itself |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| Specification (RFC) | [RFC 826](https://www.rfc-editor.org/rfc/rfc826) | An Ethernet Address Resolution Protocol (RFC 826) |
| Attack pattern (CAPEC) | [CAPEC-94](https://capec.mitre.org/data/definitions/94.html) | Adversary in the Middle (AiTM) (CAPEC) |
| ATT&CK technique | [T1557.002](https://attack.mitre.org/techniques/T1557/002/) | Adversary-in-the-Middle: ARP Cache Poisoning (ATT&CK). |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** real containers generate the traffic. The peer streams UDP to the victim for a learning window of at least 8 seconds; the attacker then either poisons both ARP caches and relays in userspace or leaves the stream direct in the benign twin.

## What it contains

- **Protocol:** UDP over port 5000, broadcast and unicast ARP, and one harmless ICMP probe.
- **Made for:** `montimage-projects/security-rule-generator` baseline-learning rules that learn the first seconds of a trace and then detect an IP-MAC binding change.
- **Mission scope:** one victim UDP receiver, one benign peer and one attacker/generator on an internal TEST-NET Docker network; a direct victim-peer baseline is learned before the attacker changes the peer IP's observed MAC binding.

### Exchange

30 of 200 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>192.0.2.30
  participant p1 as Victim<br/>192.0.2.10
  participant p2 as Peer<br/>192.0.2.20
  participant p3 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p2->>p3: [1] 0.000 s ARP Who has 192.0.2.10? Tell 192.0.2.20
  p1-->>p2: [2] 0.000 s ARP 192.0.2.10 is at 02:00:00:00:00:10
  p2->>p1: [3] 0.000 s UDP 48972 → 5000 Len=7
  p1-->>p2: [4] 0.000 s UDP 5000 → 48972 Len=11
  p2->>p1: [5] 0.200 s UDP 48972 → 5000 Len=7
  p1-->>p2: [6] 0.201 s UDP 5000 → 48972 Len=11
  p2->>p1: [7] 0.401 s UDP 48972 → 5000 Len=7
  p1-->>p2: [8] 0.401 s UDP 5000 → 48972 Len=11
  p2->>p1: [9] 0.601 s UDP 48972 → 5000 Len=7
  p1-->>p2: [10] 0.601 s UDP 5000 → 48972 Len=11
  p0->>p3: [11] 0.615 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p2->>p1: [12] 0.801 s UDP 48972 → 5000 Len=7
  p1-->>p2: [13] 0.802 s UDP 5000 → 48972 Len=11
  p0->>p3: [14] 0.944 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p2->>p1: [15] 1.002 s UDP 48972 → 5000 Len=7
  p1-->>p2: [16] 1.002 s UDP 5000 → 48972 Len=11
  p2->>p1: [17] 1.202 s UDP 48972 → 5000 Len=7
  p1-->>p2: [18] 1.203 s UDP 5000 → 48972 Len=11
  p0->>p3: [19] 1.267 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p2->>p1: [20] 1.403 s UDP 48972 → 5000 Len=7
  p1-->>p2: [21] 1.403 s UDP 5000 → 48972 Len=11
  p2->>p1: [22] 1.603 s UDP 48972 → 5000 Len=7
  p1-->>p2: [23] 1.603 s UDP 5000 → 48972 Len=11
  p2->>p1: [24] 1.804 s UDP 48972 → 5000 Len=8
  p1-->>p2: [25] 1.804 s UDP 5000 → 48972 Len=12
  p2->>p1: [26] 2.004 s UDP 48972 → 5000 Len=8
  p1-->>p2: [27] 2.004 s UDP 5000 → 48972 Len=12
  p2->>p1: [28] 2.204 s UDP 48972 → 5000 Len=8
  p1-->>p2: [29] 2.205 s UDP 5000 → 48972 Len=12
  p2->>p1: [30] 2.405 s UDP 48972 → 5000 Len=8
  Note over p0,p1: 170 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [14, 11, 10, 10, 10, 12, 10, 10, 10, 16, 12, 9, 9, 10, 9, 10, 11, 9, 5, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 176
  "ARP" : 20
  "ICMP" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:200 bytes:10198
  arp                                    frames:20 bytes:840
    text                                 frames:11 bytes:462
  ip                                     frames:180 bytes:9358
    udp                                  frames:176 bytes:9122
      data                               frames:176 bytes:9122
    icmp                                 frames:4 bytes:236
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.20           <-> 192.0.2.10                85 4581 bytes      91 4541 bytes     176 9122 bytes     0.000018000        19.7950
192.0.2.30           <-> 192.0.2.10                 2 118 bytes       2 118 bytes       4 236 bytes     9.583391000         0.2228
```

Packets (first 40 of 200) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 02:00:00:00:00:20 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.20
    2   0.000014 02:00:00:00:00:10 → 02:00:00:00:00:20 ARP 42 192.0.2.10 is at 02:00:00:00:00:10
    3   0.000018   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
    4   0.000106   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
    5   0.200257   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
    6   0.200598   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
    7   0.400979   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
    8   0.401058   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
    9   0.601229   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   10   0.601293   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   11   0.615015 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   12   0.801461   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   13   0.801543   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   14   0.944134 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   15   1.001735   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   16   1.001834   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   17   1.202278   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   18   1.202512   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   19   1.266868 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   20   1.402866   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   21   1.403000   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   22   1.603323   192.0.2.20 → 192.0.2.10   UDP 49 48972 → 5000 Len=7
   23   1.603474   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 48972 Len=11
   24   1.803711   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   25   1.803819   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   26   2.004017   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   27   2.004124   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   28   2.204471   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   29   2.204666   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   30   2.404865   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   31   2.405055   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   32   2.605307   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   33   2.605441   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   34   2.805649   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   35   2.805708   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   36   3.006198   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   37   3.006426   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   38   3.206842   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
   39   3.207081   192.0.2.10 → 192.0.2.20   UDP 54 5000 → 48972 Len=12
   40   3.407612   192.0.2.20 → 192.0.2.10   UDP 50 48972 → 5000 Len=8
… 160 more
```

</details>

## Mechanism: baseline window then an ARP IP-MAC binding deviation

**Who is who:** the `victim` is a UDP receiver at `192.0.2.10`; the `peer` is a benign streaming host at `192.0.2.20`; the `generator` is the attacker at `192.0.2.30`. Each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, peer `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`.

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: learning window, at least 8 s
  P->>V: direct UDP stream and acknowledgements
  A->>V: harmless ICMP probe before the modes diverge
  Note over A: attack only
  A->>V: forged ARP reply mapping peer IP to attacker MAC
  A->>P: forged ARP reply mapping victim IP to attacker MAC
  loop poisoned exchange
    P->>A: UDP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: acknowledgement whose IP destination is peer
    A->>P: userspace relay of the same IP packet
  end
```

The lab derives from `arp-mitm` but is a separate template so the original template can evolve independently. The peer first streams directly to the victim for the stated learning window. In attack mode the attacker then sends targeted ARP replies that bind the peer IP to the attacker MAC at the victim, and the victim IP to the attacker MAC at the peer. The IP source and destination stay those of the real hosts, but frames after poisoning are addressed at Ethernet layer to the attacker, which relays them in userspace. Although Docker starts the generator namespace with kernel forwarding available, attack mode installs forward-chain drops for victim/peer UDP; only the Scapy userspace relay can carry the poisoned stream.

The capture shares the victim's network namespace. Its BPF keeps ARP, ICMP and the UDP stream, but only frames sourced from the three documented fixed MACs. This keeps Docker's startup address-configuration frames, which can use temporary Docker-assigned MACs before the lab scripts set the fixed MACs, out of the learning window while retaining the victim-side ARP and relay evidence. Frames relayed onward from attacker to peer do not traverse the victim interface; the victim-side relay direction is enough to prove the changed binding.

### In this trace

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: first 8 s, direct baseline only
  P->>V: UDP frame
  V-->>P: acknowledgement
  A->>V: harmless ICMP probe
  loop every poison interval after the window
    A->>V: forged reply peer IP is at attacker MAC
    A->>P: forged reply victim IP is at attacker MAC
  end
  loop relayed stream
    P->>A: UDP frame for victim IP
    A->>V: relayed with attacker Ethernet source
    V->>A: acknowledgement for peer IP
    A->>P: relayed with attacker Ethernet source
  end
```

The attack trace is a baseline-then-deviation pair in one capture: the first 8 seconds contain the direct UDP exchange and no peer-IP binding to the attacker MAC; after that boundary the forged binding and relayed frames appear. The same ICMP probe as the benign mode marks the generator host without claiming another host's address.

### References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && udp.port == 5000", "min": 10, "endpoints": 2, "claim": "the first 8 seconds learn a direct victim-peer UDP baseline"},
  {"filter": "frame.time_relative < 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30", "max": 0, "claim": "no IP-MAC binding deviation occurs in the first 8 seconds"},
  {"filter": "frame.time_relative < 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "max": 0, "claim": "no relayed peer-IP frame occurs in the first 8 seconds"},
  {"filter": "frame.time_relative >= 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30", "min": 1, "claim": "after the learning window the victim is told the peer IP is at the attacker MAC"},
  {"filter": "frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "min": 5, "claim": "after the learning window relayed peer-IP frames reach the victim from the attacker MAC"},
  {"filter": "frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30 && ip.ttl < 64", "max": 0, "claim": "no relayed peer-IP frame is kernel-forwarded with a decremented TTL"},
  {"filter": "icmp.type == 5", "max": 0, "claim": "the kernel's ICMP redirect side effect is suppressed"},
  {"filter": "icmp.type == 8 && ip.src == 192.0.2.30 && ip.dst == 192.0.2.10", "min": 1, "claim": "the attacker host makes the same harmless probe in both modes"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 200 frames (1..10000)
- PASS 'frame.time_relative < 8 && udp.port == 5000' matches 80 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2 [claim: the first 8 seconds learn a direct victim-peer UDP baseline]
- PASS 'frame.time_relative < 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no IP-MAC binding deviation occurs in the first 8 seconds]
- PASS 'frame.time_relative < 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no relayed peer-IP frame occurs in the first 8 seconds]
- PASS 'frame.time_relative >= 8 && arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.dst.proto_ipv4 == 192.0.2.10 && arp.src.hw_mac == 02:00:00:00:00:30' matches 11 frame(s), expected 1..∞ [claim: after the learning window the victim is told the peer IP is at the attacker MAC]
- PASS 'frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30' matches 34 frame(s), expected 5..∞ [claim: after the learning window relayed peer-IP frames reach the victim from the attacker MAC]
- PASS 'frame.time_relative >= 8 && ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30 && ip.ttl < 64' matches 0 frame(s), expected 0..0 [claim: no relayed peer-IP frame is kernel-forwarded with a decremented TTL]
- PASS 'icmp.type == 5' matches 0 frame(s), expected 0..0 [claim: the kernel's ICMP redirect side effect is suppressed]
- PASS 'icmp.type == 8 && ip.src == 192.0.2.30 && ip.dst == 192.0.2.10' matches 2 frame(s), expected 1..∞ [claim: the attacker host makes the same harmless probe in both modes]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 10 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap ( arp or icmp or udp port 5000 ) and ( ether src 02:00:00:00:00:10 or ether src 02:00:00:00:00:20 or ether src 02:00:00:00:00:30 )` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/arp_mitm.py attack` |
| peer | `python:3.12-slim` | `python /lab/udp_echo.py peer` |
| victim | `python:3.12-slim` | `python /lab/udp_echo.py victim` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-arp-binding-baseline-generator:latest` | `sha256:393c67f80200` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`arp_mitm.py`](../arp_mitm.py) | `8bf087f2b0b14740…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a0ce4f674d4d3cdf…` | same |
| [`udp_echo.py`](../udp_echo.py) | `17a2fa6dd9add96d…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91f1b24e2813fb34…` | same |

Generator output (last 2 lines of [`attack.generator.log`](attack.generator.log)):

```text
attack: direct exchange for 8s before poisoning
attack: relayed 34 peer-to-victim, 32 victim-to-peer
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`arp-binding-baseline`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
