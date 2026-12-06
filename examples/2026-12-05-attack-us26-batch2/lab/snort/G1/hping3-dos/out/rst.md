# rst.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:52Z; regenerate with: cyberlab doc <lab> rst.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:58:51Z |
| Frames | 1524 (ether, pcap) |
| Duration | 4.930960 seconds (first packet 2026-12-05 20:58:34.564621 UTC) |
| Size | 110486 bytes |
| SHA-256 | `58c36d4bc0aa638b0715f6b7263edb24d5da05de44ce27f3990e718bfb225724` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::c03a:72ff:fe6d:17e9"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::7cc2:9cff:fef7:5c81"]
  end
  n0 -- "1500 frames" --> n1
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `ba:d1:87:cb:a1:56` | `generator` (built from `generator-image/`) | 1500 | 0 | Docker, while the lab ran |
| Server | `203.0.113.2` | — | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 0 | 1500 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::c03a:72ff:fe6d:17e9` | `c2:3a:72:6d:17:e9` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::7cc2:9cff:fef7:5c81` | `7e:c2:9c:f7:5c:81` | — | 12 | 0 | Docker, while the lab ran |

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
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;c03a#58;72ff#58;fe6d#58;17e9
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;7cc2#58;9cff#58;fef7#58;5c81
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.117 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.153 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.368 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.618 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.766 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [7] 0.818 s MDNS Standard query response 0x0000 TXT, cache flush AAAA…
  p4->>p3: [8] 0.882 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.919 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [10] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [11] 1.134 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.320 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [13] 1.384 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [14] 1.583 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [15] 1.767 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [16] 1.984 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [17] 2.086 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p0->>p1: [18] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [19] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [20] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [21] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [22] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [23] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [24] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [25] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [26] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [27] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [28] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [29] 2.635 s TCP 46828 → 80 [RST]
  p0->>p1: [30] 2.635 s TCP 46828 → 80 [RST]
  Note over p0,p1: 1494 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [3, 1, 0, 2, 3, 2, 2, 1, 1, 1, 1, 0, 0, 1501, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1]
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
eth                                      frames:1524 bytes:86078
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:1500 bytes:81000
    tcp                                  frames:1500 bytes:81000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2                0 0 bytes      1500 81 kB        1500 81 kB         2.634520000         0.0070
```

Packets (first 40 of 1524) (`tshark -n -r rst.pcap`):

```text
    1   0.000000 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.117128 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.e.7.1.d.6.e.f.f.f.2.7 …
    3   0.152696 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.367541 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.e.7.1.d.6.e.f.f.f.2.7 …
    5   0.618387 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.e.7.1.d.6.e.f.f.f.2.7 …
    6   0.765724 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.817979 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c03a:72ff:fe6d:17e9 PTR, cache flush dgx-spark.local SRV, cac …
    8   0.882407 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.c.5.7.f.e.f.f.f.c.9 …
    9   0.919085 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   10   1.000703 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   11   1.133965 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.c.5.7.f.e.f.f.f.c.9 …
   12   1.319866 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   13   1.383854 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.c.5.7.f.e.f.f.f.c.9 …
   14   1.583407 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::7cc2:9cff:fef7:5c81 PTR, cache flush dgx-spark.local SRV, cac …
   15   1.766717 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.984320 fe80::c03a:72ff:fe6d:17e9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c03a:72ff:fe6d:17e9 PTR, cache flush dgx-spark.local SRV, cac …
   17   2.086205 fe80::7cc2:9cff:fef7:5c81 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   18   2.634520  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   19   2.634561  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   20   2.634567  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   21   2.634571  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   22   2.634576  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   23   2.634580  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   24   2.634584  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   25   2.634589  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   26   2.634594  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   27   2.634599  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   28   2.634604  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   29   2.634611  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   30   2.634616  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   31   2.634620  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   32   2.634624  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   33   2.634629  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   34   2.634634  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   35   2.634641  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   36   2.634645  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   37   2.634650  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   38   2.634656  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   39   2.634662  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
   40   2.634666  203.0.113.3 → 203.0.113.2  TCP 54 46828 → 80 [RST] Seq=1 Win=1480 Len=0
… 1484 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## rst.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "tcp.flags.reset==1 && ip.dst==203.0.113.2", "min": 1200, "claim": "TCP reset flood: >=1200 RST segments to the victim (nping)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1524 frames (1..40000)
- PASS 'tcp.flags.reset==1 && ip.dst==203.0.113.2' matches 1500 frame(s), expected 1200..∞ [claim: TCP reset flood: >=1200 RST segments to the victim (nping)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode rst"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/rst.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 3 checks, PASS"]
  s6["out/rst.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> rst`
- **Environment:** `MODE=rst`, `PCAP=rst`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/rst.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py rst` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `7436c30da0111270…` | same |
| [`hping3_driver.py`](../hping3_driver.py) | `89ec0c1c541a4e8d…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

Generator output (last 15 lines of [`rst.generator.log`](rst.generator.log)):

```text
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
SENT (0.0363s) TCP 203.0.113.3:46828 > 203.0.113.2:80 R ttl=64 id=21319 iplen=40  seq=4127472100 win=1480 
 
Max rtt: N/A | Min rtt: N/A | Avg rtt: N/A
Raw packets sent: 1500 (60.000KB) | Rcvd: 0 (0B) | Lost: 1500 (100.00%)
Nping done: 1 IP address pinged in 0.04 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> rst` with the copy as `<lab-dir>`. It regenerates `out/rst.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
