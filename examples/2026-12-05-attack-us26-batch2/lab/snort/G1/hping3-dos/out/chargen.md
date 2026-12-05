# chargen.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:56:44Z; regenerate with: cyberlab doc <lab> chargen.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:56:43Z |
| Frames | 2430 (ether, pcap) |
| Duration | 4.555961 seconds (first packet 2026-12-05 20:56:26.498647 UTC) |
| Size | 236858 bytes |
| SHA-256 | `a835068d0c19dfcc00710d27648dacfa5b0a7de8a511e9452220c912a06aa82b` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::149c:c2ff:fef6:5ca0"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::44a:bbff:fec0:45c0"]
  end
  n0 -- "1206 frames" --> n1
  n1 -- "1200 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `ae:e7:73:8a:1d:a0` | `generator` (built from `generator-image/`) | 1206 | 1200 | Docker, while the lab ran |
| Server | `203.0.113.2` | `66:30:30:1d:2f:84` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 1200 | 1206 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::149c:c2ff:fef6:5ca0` | `16:9c:c2:f6:5c:a0` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::44a:bbff:fec0:45c0` | `06:4a:bb:c0:45:c0` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 2430 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;149c#58;c2ff#58;fef6#58;5ca0
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;44a#58;bbff#58;fec0#58;45c0
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.145 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.194 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [4] 0.318 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [5] 0.396 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.463 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.512 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.646 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.714 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.847 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [11] 0.964 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [13] 1.165 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [14] 1.319 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.390 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.708 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p0->>p1: [17] 2.014 s UDP 1238 → 19 Len=0
  p1-->>p0: [18] 2.014 s Chargen Chargen
  p0->>p1: [19] 2.014 s UDP 1239 → 19 Len=0
  p0->>p1: [20] 2.014 s ICMP Destination unreachable (Port unreachable)
  p1-->>p0: [21] 2.014 s Chargen Chargen
  p0->>p1: [22] 2.014 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [23] 2.015 s UDP 1240 → 19 Len=0
  p1-->>p0: [24] 2.015 s Chargen Chargen
  p0->>p1: [25] 2.015 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [26] 2.015 s UDP 1241 → 19 Len=0
  p1-->>p0: [27] 2.015 s Chargen Chargen
  p0->>p1: [28] 2.015 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [29] 2.015 s UDP 1242 → 19 Len=0
  p1-->>p0: [30] 2.015 s Chargen Chargen
  Note over p0,p1: 2400 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4"]
  y-axis "frames"
  bar [3, 2, 2, 2, 2, 2, 2, 0, 1, 0, 1184, 1224, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 1200
  "Chargen" : 1200
  "MDNS" : 24
  "ICMP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2430 bytes:197954
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:2406 bytes:192876
    udp                                  frames:2400 bytes:192000
      chargen                            frames:1200 bytes:141600
    icmp                                 frames:6 bytes:876
      chargen                            frames:6 bytes:876
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2             1200 141 kB       1206 51 kB        2406 192 kB        2.014077000         0.3791
```

Packets (first 40 of 2430) (`tshark -n -r chargen.pcap`):

```text
    1   0.000000 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.145463 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.c.5.6.f.e.f.f.f.2.c …
    3   0.193761 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.318470 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    5   0.396071 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.c.5.6.f.e.f.f.f.2.c …
    6   0.463494 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.c.5.4.0.c.e.f.f.f.b.b. …
    7   0.511822 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.646291 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.c.5.6.f.e.f.f.f.2.c …
    9   0.714227 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.c.5.4.0.c.e.f.f.f.b.b. …
   10   0.847259 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::149c:c2ff:fef6:5ca0 PTR, cache flush dgx-spark.local SRV, cac …
   11   0.963902 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.c.5.4.0.c.e.f.f.f.b.b. …
   12   1.000179 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.164708 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::44a:bbff:fec0:45c0 PTR, cache flush dgx-spark.local SRV, cache …
   14   1.319149 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.389551 fe80::149c:c2ff:fef6:5ca0 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   16   1.707647 fe80::44a:bbff:fec0:45c0 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spar …
   17   2.014077  203.0.113.3 → 203.0.113.2  UDP 42 1238 → 19 Len=0
   18   2.014383  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   19   2.014406  203.0.113.3 → 203.0.113.2  UDP 42 1239 → 19 Len=0
   20   2.014431  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   21   2.014461  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   22   2.014471  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   23   2.014715  203.0.113.3 → 203.0.113.2  UDP 42 1240 → 19 Len=0
   24   2.014749  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   25   2.014769  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   26   2.015026  203.0.113.3 → 203.0.113.2  UDP 42 1241 → 19 Len=0
   27   2.015153  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   28   2.015182  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   29   2.015337  203.0.113.3 → 203.0.113.2  UDP 42 1242 → 19 Len=0
   30   2.015488  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   31   2.015524  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   32   2.015647  203.0.113.3 → 203.0.113.2  UDP 42 1243 → 19 Len=0
   33   2.015690  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   34   2.015727  203.0.113.3 → 203.0.113.2  ICMP 146 Destination unreachable (Port unreachable)
   35   2.015958  203.0.113.3 → 203.0.113.2  UDP 42 1244 → 19 Len=0
   36   2.015983  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   37   2.016269  203.0.113.3 → 203.0.113.2  UDP 42 1245 → 19 Len=0
   38   2.016307  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
   39   2.016579  203.0.113.3 → 203.0.113.2  UDP 42 1246 → 19 Len=0
   40   2.016602  203.0.113.2 → 203.0.113.3  Chargen 118 Chargen
… 2390 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## chargen.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "udp.dstport==19 && ip.dst==203.0.113.2", "min": 800, "claim": "Fraggle: >=800 spoofed UDP requests to chargen port 19"},
  {"filter": "udp.srcport==19", "min": 1, "claim": "the chargen service answers (amplified replies present)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2430 frames (1..40000)
- PASS 'udp.dstport==19 && ip.dst==203.0.113.2' matches 1200 frame(s), expected 800..∞ [claim: Fraggle: >=800 spoofed UDP requests to chargen port 19]
- PASS 'udp.srcport==19' matches 1206 frame(s), expected 1..∞ [claim: the chargen service answers (amplified replies present)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode chargen"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/chargen.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/chargen.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> chargen`
- **Environment:** `MODE=chargen`, `PCAP=chargen`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/chargen.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py chargen` |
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

Generator output (last 15 lines of [`chargen.generator.log`](chargen.generator.log)):

```text
len=104 ip=203.0.113.2 ttl=64 DF id=40891 seq=1185 rtt=1.3 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40892 seq=1186 rtt=1.0 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40893 seq=1187 rtt=0.6 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40894 seq=1188 rtt=0.3 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40895 seq=1189 rtt=2.9 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40896 seq=1190 rtt=2.6 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40897 seq=1191 rtt=2.3 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40898 seq=1192 rtt=1.9 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40899 seq=1193 rtt=1.6 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40900 seq=1194 rtt=1.3 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40901 seq=1195 rtt=1.0 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40902 seq=1196 rtt=0.7 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40903 seq=1197 rtt=0.4 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40904 seq=1198 rtt=0.1 ms
len=104 ip=203.0.113.2 ttl=64 DF id=40905 seq=1199 rtt=2.7 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> chargen` with the copy as `<lab-dir>`. It regenerates `out/chargen.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
