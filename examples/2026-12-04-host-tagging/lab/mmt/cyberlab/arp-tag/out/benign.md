# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T13:33:31Z; regenerate with: cyberlab doc <lab> benign.pcap -->

The same hosts, streams and tail, with no forged binding and no relay.

| | |
|---|---|
| Mission | an ARP-poisoning MitM whose attacker host keeps sending after the first alert, beside a bystander that must stay untagged |
| Standards | [RFC 826](https://www.rfc-editor.org/rfc/rfc826), [CAPEC-94](https://capec.mitre.org/data/definitions/94.html), [T1557.002](https://attack.mitre.org/techniques/T1557/002/) |
| Lab | `arp-tag` |
| Origin | **lab capture** |
| Created | 2026-12-04T13:33:29Z |
| Frames | 543 (ether, pcap) |
| Duration | 31.867096 seconds (first packet 2026-12-04 13:32:50.594080 UTC) |
| Size | 36920 bytes |
| SHA-256 | `adc2fcf8bd9f5c46874982de0cf398ae80b822f3eacfeb8b40c48adb7ef07b08` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `192.0.2.10`** (lab service `victim`, `python:3.12-slim`); **Bystander `192.0.2.40`** (lab service `bystander`, `python:3.12-slim`); **Peer `192.0.2.20`** (lab service `peer`, `python:3.12-slim`); **Attacker `192.0.2.30`** (lab service `generator`, built from `generator-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>192.0.2.10<br/>service victim<br/>python:3.12-slim"]
    n1["Bystander<br/>192.0.2.40<br/>service bystander<br/>python:3.12-slim"]
    n2["Peer<br/>192.0.2.20<br/>service peer<br/>python:3.12-slim"]
    n3["Attacker<br/>192.0.2.30<br/>service generator<br/>built from generator-image/"]
    n4["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "161 frames" --> n1
  n1 -- "160 frames" --> n0
  n0 -- "102 frames" --> n2
  n2 -- "101 frames" --> n0
  n3 -- "6 frames" --> n4
  n3 -- "5 frames" --> n0
  n0 -- "4 frames" --> n3
  n0 -- "2 frames" --> n4
  n2 -- "1 frame" --> n4
  n1 -- "1 frame" --> n4
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
  class n3 attacker
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `192.0.2.10` | `02:00:00:00:00:10` | `victim` (`python:3.12-slim`) | 269 | 266 | `Roles:` line in mechanism.md |
| Bystander | `192.0.2.40` | `02:00:00:00:00:40` | `bystander` (`python:3.12-slim`) | 161 | 161 | `Roles:` line in mechanism.md |
| Peer | `192.0.2.20` | `02:00:00:00:00:20` | `peer` (`python:3.12-slim`) | 102 | 102 | `Roles:` line in mechanism.md |
| Attacker | `192.0.2.30` | `02:00:00:00:00:30` | `generator` (built from `generator-image/`) | 11 | 4 | `Roles:` line in mechanism.md |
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

30 of 543 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Peer<br/>192.0.2.20
  participant p1 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p2 as Victim<br/>192.0.2.10
  participant p3 as Bystander<br/>192.0.2.40
  participant p4 as Attacker<br/>192.0.2.30
  p0->>p1: [1] 0.000 s ARP Who has 192.0.2.10? Tell 192.0.2.20
  p2->>p0: [2] 0.000 s ARP 192.0.2.10 is at 02:00:00:00:00:10
  p0->>p2: [3] 0.000 s UDP 41641 → 5000 Len=7
  p2->>p0: [4] 0.000 s UDP 5000 → 41641 Len=11
  p3->>p1: [5] 0.184 s ARP Who has 192.0.2.10? Tell 192.0.2.40
  p2->>p3: [6] 0.184 s ARP 192.0.2.10 is at 02:00:00:00:00:10
  p3->>p2: [7] 0.184 s UDP 38604 → 5000 Len=7
  p2->>p3: [8] 0.184 s UDP 5000 → 38604 Len=11
  p0->>p2: [9] 0.201 s UDP 41641 → 5000 Len=7
  p2->>p0: [10] 0.201 s UDP 5000 → 41641 Len=11
  p3->>p2: [11] 0.385 s UDP 38604 → 5000 Len=7
  p2->>p3: [12] 0.385 s UDP 5000 → 38604 Len=11
  p0->>p2: [13] 0.402 s UDP 41641 → 5000 Len=7
  p2->>p0: [14] 0.402 s UDP 5000 → 41641 Len=11
  p4->>p1: [15] 0.569 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p3->>p2: [16] 0.585 s UDP 38604 → 5000 Len=7
  p2->>p3: [17] 0.585 s UDP 5000 → 38604 Len=11
  p0->>p2: [18] 0.602 s UDP 41641 → 5000 Len=7
  p2->>p0: [19] 0.602 s UDP 5000 → 41641 Len=11
  p3->>p2: [20] 0.786 s UDP 38604 → 5000 Len=7
  p2->>p3: [21] 0.786 s UDP 5000 → 38604 Len=11
  p0->>p2: [22] 0.802 s UDP 41641 → 5000 Len=7
  p2->>p0: [23] 0.803 s UDP 5000 → 41641 Len=11
  p4->>p1: [24] 0.881 s ARP Gratuitous ARP for 192.0.2.30 (Reply)
  p3->>p2: [25] 0.986 s UDP 38604 → 5000 Len=7
  p2->>p3: [26] 0.986 s UDP 5000 → 38604 Len=11
  p0->>p2: [27] 1.003 s UDP 41641 → 5000 Len=7
  p2->>p0: [28] 1.003 s UDP 5000 → 41641 Len=11
  p3->>p2: [29] 1.186 s UDP 38604 → 5000 Len=7
  p2->>p3: [30] 1.186 s UDP 5000 → 38604 Len=11
  Note over p0,p1: 513 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30"]
  y-axis "frames"
  bar [47, 40, 44, 40, 45, 40, 40, 40, 40, 40, 20, 20, 20, 21, 26, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 518
  "ARP" : 17
  "ICMP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:543 bytes:28208
  arp                                    frames:17 bytes:714
  ip                                     frames:526 bytes:27494
    udp                                  frames:518 bytes:27022
      data                               frames:518 bytes:27022
    icmp                                 frames:8 bytes:472
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.40           <-> 192.0.2.10               159 8637 bytes     159 8001 bytes     318 16 kB         0.183945000        31.6832
192.0.2.20           <-> 192.0.2.10               100 5392 bytes     100 4992 bytes     200 10 kB         0.000030000        19.8892
192.0.2.30           <-> 192.0.2.10                 4 236 bytes       4 236 bytes       8 472 bytes     9.501541000        19.5599
```

Packets (first 40 of 543) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 02:00:00:00:00:20 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.20
    2   0.000013 02:00:00:00:00:10 → 02:00:00:00:00:20 ARP 42 192.0.2.10 is at 02:00:00:00:00:10
    3   0.000030   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
    4   0.000471   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
    5   0.183915 02:00:00:00:00:40 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.40
    6   0.183930 02:00:00:00:00:10 → 02:00:00:00:00:40 ARP 42 192.0.2.10 is at 02:00:00:00:00:10
    7   0.183945   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
    8   0.184035   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
    9   0.200769   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   10   0.200852   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   11   0.384957   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   12   0.385037   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   13   0.401601   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   14   0.401674   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   15   0.569364 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   16   0.585413   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   17   0.585496   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   18   0.602039   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   19   0.602135   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   20   0.785672   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   21   0.785791   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   22   0.802407   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   23   0.802515   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   24   0.881354 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   25   0.986021   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   26   0.986118   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   27   1.002726   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   28   1.002806   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   29   1.186345   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   30   1.186450   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   31   1.191346 02:00:00:00:00:30 → ff:ff:ff:ff:ff:ff ARP 42 Gratuitous ARP for 192.0.2.30 (Reply)
   32   1.203043   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   33   1.203112   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   34   1.386712   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   35   1.386831   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   36   1.403307   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
   37   1.403411   192.0.2.10 → 192.0.2.20   UDP 53 5000 → 41641 Len=11
   38   1.587031   192.0.2.40 → 192.0.2.10   UDP 49 38604 → 5000 Len=7
   39   1.587097   192.0.2.10 → 192.0.2.40   UDP 53 5000 → 38604 Len=11
   40   1.603652   192.0.2.20 → 192.0.2.10   UDP 49 41641 → 5000 Len=7
… 503 more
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
  participant A as Idle generator
  participant V as Victim receiver
  A->>V: same harmless ICMP probe
  loop stream interval for the whole run
    P->>V: UDP frame
    B->>V: UDP frame
  end
  Note over A: no poisoning and no relay
  A->>V: same announcement and probe after the gap
```

The benign twin uses the same hosts, timing and streams, and the same tail. No IP ever appears behind the attacker MAC, so no host gets tagged.

### References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "frame.time_relative < 8 && udp.port == 5000 && ip.addr == 192.0.2.20", "min": 10, "endpoints": 2, "claim": "the first 8 seconds learn the same direct victim-peer UDP baseline"},
  {"filter": "frame.time_relative < 8 && udp.port == 5000 && eth.src == 02:00:00:00:00:40", "min": 10, "claim": "the bystander streams to the victim inside the learning window"},
  {"filter": "frame.time_relative >= 8 && udp.port == 5000 && ip.addr == 192.0.2.20", "min": 10, "endpoints": 2, "claim": "the direct victim-peer baseline continues after the learning window"},
  {"filter": "frame.time_relative >= 8 && udp.port == 5000 && eth.addr == 02:00:00:00:00:40", "min": 10, "endpoints": 2, "claim": "the bystander exchange continues after the learning window"},
  {"filter": "arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.src.hw_mac == 02:00:00:00:00:30", "max": 0, "claim": "no spoofed ARP reply binds the peer IP to the attacker MAC"},
  {"filter": "ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30", "max": 0, "claim": "no peer-IP frame is relayed from the attacker MAC"},
  {"filter": "eth.src == 02:00:00:00:00:30 && (icmp.type == 8 || (arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.30))", "min": 2, "claim": "the attacker host makes the same truthful announcement and probe as in the attack trace"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 543 frames (1..10000)
- PASS 'frame.time_relative < 8 && udp.port == 5000 && ip.addr == 192.0.2.20' matches 80 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2 [claim: the first 8 seconds learn the same direct victim-peer UDP baseline]
- PASS 'frame.time_relative < 8 && udp.port == 5000 && eth.src == 02:00:00:00:00:40' matches 40 frame(s), expected 10..∞ [claim: the bystander streams to the victim inside the learning window]
- PASS 'frame.time_relative >= 8 && udp.port == 5000 && ip.addr == 192.0.2.20' matches 120 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2 [claim: the direct victim-peer baseline continues after the learning window]
- PASS 'frame.time_relative >= 8 && udp.port == 5000 && eth.addr == 02:00:00:00:00:40' matches 238 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2 [claim: the bystander exchange continues after the learning window]
- PASS 'arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.20 && arp.src.hw_mac == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no spoofed ARP reply binds the peer IP to the attacker MAC]
- PASS 'ip.src == 192.0.2.20 && ip.dst == 192.0.2.10 && udp.dstport == 5000 && eth.src == 02:00:00:00:00:30' matches 0 frame(s), expected 0..0 [claim: no peer-IP frame is relayed from the attacker MAC]
- PASS 'eth.src == 02:00:00:00:00:30 && (icmp.type == 8 || (arp.opcode == 2 && arp.src.proto_ipv4 == 192.0.2.30))' matches 11 frame(s), expected 2..∞ [claim: the attacker host makes the same truthful announcement and probe as in the attack trace]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| bystander | `python:3.12-slim` | `python /lab/udp_echo.py peer` |
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap ( arp or icmp or udp port 5000 ) and ( ether src 02:00:00:00:00:10 or ether src 02:00:00:00:00:20 or ether src 02:00:00:00:00:30 or ether src 02:00:00:00:00:40 )` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/arp_mitm.py benign` |
| peer | `python:3.12-slim` | `python /lab/udp_echo.py peer` |
| victim | `python:3.12-slim` | `python /lab/udp_echo.py victim` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| `cyberlab-arp-tag-generator:latest` | `sha256:ede78be3e3b8` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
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

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign: victim/peer stream left direct; no ARP poisoning
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`arp-tag`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
