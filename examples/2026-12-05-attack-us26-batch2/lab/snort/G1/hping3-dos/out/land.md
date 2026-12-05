# land.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:09Z; regenerate with: cyberlab doc <lab> land.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:08Z |
| Frames | 1524 (ether, pcap) |
| Duration | 4.384080 seconds (first packet 2026-12-05 20:54:51.716918 UTC) |
| Size | 110344 bytes |
| SHA-256 | `1e70a65a400f254a9350daa195b12d73bb933f347b5510b6b01dfce7cb47510f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n1["Other (multicast)<br/>ff02::fb"]
    n2["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::70bc:8dff:feb0:6e79"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::8cfb:9ff:fec0:2bfd"]
  end
  n2 -- "12 frames" --> n1
  n3 -- "12 frames" --> n1
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Server | `203.0.113.2` | `e2:3b:99:27:53:ba` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 1500 | 1500 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::70bc:8dff:feb0:6e79` | `72:bc:8d:b0:6e:79` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::8cfb:9ff:fec0:2bfd` | `8e:fb:09:c0:2b:fd` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 1524 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Server<br/>203.0.113.2
  participant p1 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;70bc#58;8dff#58;feb0#58;6e79
  participant p2 as Other (multicast)<br/>ff02#58;#58;fb
  participant p3 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;8cfb#58;9ff#58;fec0#58;2bfd
  p1->>p2: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p1->>p2: [2] 0.024 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [3] 0.061 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p1->>p2: [4] 0.275 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [5] 0.526 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [6] 0.574 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p3->>p2: [7] 0.599 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [8] 0.636 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p1->>p2: [9] 0.726 s MDNS Standard query response 0x0000 TXT, cache flush AAAA…
  p3->>p2: [10] 0.850 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p1->>p2: [11] 1.012 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p1->>p2: [12] 1.062 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p3->>p2: [13] 1.100 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p3->>p2: [14] 1.300 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [15] 1.587 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p3->>p2: [16] 1.638 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p1->>p2: [17] 1.739 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [18] 2.313 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0-->>p0: [19] 2.564 s TCP 80 → 80 [SYN]
  p0-->>p0: [20] 2.564 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [21] 2.564 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [22] 2.565 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [23] 2.565 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [24] 2.565 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [25] 2.565 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [26] 2.566 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [27] 2.566 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [28] 2.566 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [29] 2.566 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [30] 2.567 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  Note over p0,p1: 1494 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2"]
  y-axis "frames"
  bar [3, 1, 3, 2, 1, 3, 1, 1, 2, 0, 0, 1, 153, 856, 491, 2, 0, 0, 3, 0, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 1500
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1524 bytes:85936
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:1500 bytes:81000
    tcp                                  frames:1500 bytes:81000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.2          <-> 203.0.113.2                0 0 bytes      1500 81 kB        1500 81 kB         2.563969000         0.3500
```

Packets (first 40 of 1524) (`tshark -n -r land.pcap`):

```text
    1   0.000000 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.024366 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.7.e.6.0.b.e.f.f.f.d.8 …
    3   0.061025 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    4   0.275490 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.7.e.6.0.b.e.f.f.f.d.8 …
    5   0.525662 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.7.e.6.0.b.e.f.f.f.d.8 …
    6   0.574184 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    7   0.599421 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.f.b.2.0.c.e.f.f.f.9.0. …
    8   0.636308 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    9   0.725797 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::70bc:8dff:feb0:6e79 PTR, cache flush dgx-spark.local SRV, cac …
   10   0.849749 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.f.b.2.0.c.e.f.f.f.9.0. …
   11   1.011943 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   12   1.061992 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.099934 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.f.b.2.0.c.e.f.f.f.9.0. …
   14   1.299942 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::8cfb:9ff:fec0:2bfd PTR, cache flush dgx-spark.local SRV, cache …
   15   1.587015 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   16   1.637839 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   17   1.739177 fe80::70bc:8dff:feb0:6e79 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::70bc:8dff:feb0:6e79 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.312813 fe80::8cfb:9ff:fec0:2bfd → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::8cfb:9ff:fec0:2bfd PTR, cache flush dgx-spark.local SRV, cache …
   19   2.563969  203.0.113.2 → 203.0.113.2  TCP 54 80 → 80 [SYN] Seq=0 Win=512 Len=0
   20   2.564187  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   21   2.564426  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   22   2.564676  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   23   2.564905  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   24   2.565141  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   25   2.565368  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   26   2.565588  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   27   2.565807  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   28   2.566030  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   29   2.566272  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   30   2.566503  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   31   2.566731  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   32   2.566973  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   33   2.567207  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   34   2.567418  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   35   2.567627  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   36   2.567836  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   37   2.568065  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   38   2.568323  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   39   2.568725  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   40   2.568759  203.0.113.2 → 203.0.113.2  TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
… 1484 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## land.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "tcp.flags.syn==1 && ip.src==203.0.113.2 && ip.dst==203.0.113.2", "min": 1000, "claim": "LAND: >=1000 SYNs whose source and destination are both the victim"},
  {"filter": "tcp.srcport==80 && tcp.dstport==80 && ip.src==203.0.113.2 && ip.dst==203.0.113.2", "min": 1000, "claim": "source port equals destination port (80) as in a LAND attack"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1524 frames (1..40000)
- PASS 'tcp.flags.syn==1 && ip.src==203.0.113.2 && ip.dst==203.0.113.2' matches 1500 frame(s), expected 1000..∞ [claim: LAND: >=1000 SYNs whose source and destination are both the victim]
- PASS 'tcp.srcport==80 && tcp.dstport==80 && ip.src==203.0.113.2 && ip.dst==203.0.113.2' matches 1500 frame(s), expected 1000..∞ [claim: source port equals destination port (80) as in a LAND attack]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode land"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/land.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/land.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> land`
- **Environment:** `MODE=land`, `PCAP=land`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/land.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py land` |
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
| [`hping3_driver.py`](../hping3_driver.py) | `2d87d8063cbbfda9…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 15 lines of [`land.generator.log`](land.generator.log)):

```text
DUP! len=40 ip=203.0.113.2 ttl=64 id=51069 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=59038 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=64768 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=7264 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=10108 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=33848 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=12753 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=9316 sport=80 flags=S seq=1200 win=512 rtt=68.0 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=33097 sport=80 flags=S seq=1200 win=512 rtt=68.1 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=40305 sport=80 flags=S seq=1200 win=512 rtt=70.0 ms

--- 203.0.113.2 hping statistic ---
1500 packets transmitted, 1500 packets received, 0% packet loss
round-trip min/avg/max = 0.0/44.3/93.7 ms
DUP! len=40 ip=203.0.113.2 ttl=64 id=14106 sport=80 flags=S seq=1200 win=512 rtt=70.0 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> land` with the copy as `<lab-dir>`. It regenerates `out/land.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
