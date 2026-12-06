# udp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:53:33Z; regenerate with: cyberlab doc <lab> udp.pcap -->

Direct UDP flood; chargen.pcap — Fraggle; icmp.pcap — Smurf; syn.pcap — spoofed SYN flood (window 512); land.pcap — LAND; synack.pcap — SYN-ACK reflection; benign.pcap — ordinary HTTP/DNS/ICMP.

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:53:32Z |
| Frames | 3030 (ether, pcap) |
| Duration | 4.318125 seconds (first packet 2026-12-05 20:53:16.354029 UTC) |
| Size | 210122 bytes |
| SHA-256 | `37008a6e3d03d2498fdc58edf0dbdf8b0951387e00bd06b9055785ffc624499c` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::44f7:afff:feea:cdce"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::fcf2:25ff:fe0b:6994"]
  end
  n0 -- "1506 frames" --> n1
  n1 -- "1500 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `2e:65:04:05:a6:1b` | `generator` (built from `generator-image/`) | 1506 | 1500 | Docker, while the lab ran |
| Server | `203.0.113.2` | `ae:ea:18:b2:75:d2` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 1500 | 1506 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::44f7:afff:feea:cdce` | `46:f7:af:ea:cd:ce` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::fcf2:25ff:fe0b:6994` | `fe:f2:25:0b:69:94` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 3030 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;44f7#58;afff#58;feea#58;cdce
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;fcf2#58;25ff#58;fe0b#58;6994
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [2] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [3] 0.172 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.173 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.231 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [6] 0.231 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [7] 0.423 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.423 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.673 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.673 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.874 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.874 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [14] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.454 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.454 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 2.096 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 2.096 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 2.391 s UDP 2054 → 53 Len=0
  p1-->>p0: [20] 2.391 s DNS Standard query 0x0000
  p0->>p1: [21] 2.391 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [22] 2.391 s UDP 2055 → 53 Len=0
  p1-->>p0: [23] 2.391 s DNS Standard query 0x0000
  p0->>p1: [24] 2.391 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [25] 2.391 s UDP 2056 → 53 Len=0
  p1-->>p0: [26] 2.391 s DNS Standard query 0x0000
  p0->>p1: [27] 2.391 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [28] 2.391 s UDP 2057 → 53 Len=0
  p1-->>p0: [29] 2.391 s DNS Standard query 0x0000
  p0->>p1: [30] 2.391 s ICMP Destination unreachable (Port unreachable)
  Note over p0,p1: 3000 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2"]
  y-axis "frames"
  bar [4, 2, 2, 2, 2, 2, 0, 2, 0, 0, 2, 90, 1754, 1162, 0, 2, 0, 0, 2, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 1500
  "DNS" : 1500
  "MDNS" : 24
  "ICMP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:3030 bytes:161618
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:3006 bytes:156540
    udp                                  frames:3000 bytes:156000
      dns                                frames:1500 bytes:93000
    icmp                                 frames:6 bytes:540
      dns                                frames:6 bytes:540
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2             1500 93 kB        1506 63 kB        3006 156 kB        2.390749000         0.3396
```

Packets (first 40 of 3030) (`tshark -n -r udp.pcap`):

```text
    1   0.000000 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.000024 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    3   0.172485 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.c.d.c.a.e.e.f.f.f.f.a …
    4   0.172562 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 4.9.9.6.b.0.e.f.f.f.5.2 …
    5   0.230949 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    6   0.230996 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    7   0.422526 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.c.d.c.a.e.e.f.f.f.f.a …
    8   0.422568 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 4.9.9.6.b.0.e.f.f.f.5.2 …
    9   0.673216 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY e.c.d.c.a.e.e.f.f.f.f.a …
   10   0.673259 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 4.9.9.6.b.0.e.f.f.f.5.2 …
   11   0.873662 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::44f7:afff:feea:cdce PTR, cache flush dgx-spark.local SRV, cac …
   12   0.873725 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::fcf2:25ff:fe0b:6994 PTR, cache flush dgx-spark.local SRV, cac …
   13   1.000626 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   14   1.000677 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.453978 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   16   1.454009 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   2.095673 fe80::44f7:afff:feea:cdce → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::44f7:afff:feea:cdce PTR, cache flush dgx-spark.local SRV, cac …
   18   2.095733 fe80::fcf2:25ff:fe0b:6994 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::fcf2:25ff:fe0b:6994 PTR, cache flush dgx-spark.local SRV, cac …
   19   2.390749  203.0.113.3 → 203.0.113.2  UDP 42 2054 → 53 Len=0
   20   2.390851  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   21   2.390871  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   22   2.390983  203.0.113.3 → 203.0.113.2  UDP 42 2055 → 53 Len=0
   23   2.390994  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   24   2.390999  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   25   2.391197  203.0.113.3 → 203.0.113.2  UDP 42 2056 → 53 Len=0
   26   2.391208  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   27   2.391213  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   28   2.391430  203.0.113.3 → 203.0.113.2  UDP 42 2057 → 53 Len=0
   29   2.391458  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   30   2.391468  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   31   2.391653  203.0.113.3 → 203.0.113.2  UDP 42 2058 → 53 Len=0
   32   2.391667  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   33   2.391676  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   34   2.391870  203.0.113.3 → 203.0.113.2  UDP 42 2059 → 53 Len=0
   35   2.391918  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   36   2.391947  203.0.113.3 → 203.0.113.2  ICMP 90 Destination unreachable (Port unreachable)
   37   2.392084  203.0.113.3 → 203.0.113.2  UDP 42 2060 → 53 Len=0
   38   2.392101  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   39   2.392299  203.0.113.3 → 203.0.113.2  UDP 42 2061 → 53 Len=0
   40   2.392306  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
… 2990 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## udp.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "udp.dstport==53 && ip.dst==203.0.113.2", "min": 1000, "claim": "UDP flood of >=1000 datagrams to the victim on port 53 (hping3 --udp)"},
  {"filter": "udp.length==8 && ip.dst==203.0.113.2", "min": 1000, "claim": "the flood datagrams carry no payload (hping3 default data_size 0): UDP length == 8"},
  {"filter": "ip.src && !(ip.src==203.0.113.0/28)", "max": 0, "claim": "no source outside the lab /28 (isolated, no egress)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 3030 frames (1..40000)
- PASS 'udp.dstport==53 && ip.dst==203.0.113.2' matches 1500 frame(s), expected 1000..∞ [claim: UDP flood of >=1000 datagrams to the victim on port 53 (hping3 --udp)]
- PASS 'udp.length==8 && ip.dst==203.0.113.2' matches 1500 frame(s), expected 1000..∞ [claim: the flood datagrams carry no payload (hping3 default data_size 0): UDP length == 8]
- PASS 'ip.src && !(ip.src==203.0.113.0/28)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /28 (isolated, no egress)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode udp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/udp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/udp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> udp`
- **Environment:** `MODE=udp`, `PCAP=udp`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/udp.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py udp` |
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

Generator output (last 15 lines of [`udp.generator.log`](udp.generator.log)):

```text
len=48 ip=203.0.113.2 ttl=64 DF id=45500 seq=1489 rtt=0.3 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45501 seq=1490 rtt=0.1 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45502 seq=1491 rtt=2.9 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45503 seq=1492 rtt=2.7 ms

--- 203.0.113.2 hping statistic ---
1500 packets transmitted, 1500 packets received, 0% packet loss
round-trip min/avg/max = 0.0/6.6/1003.5 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45504 seq=1493 rtt=2.5 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45505 seq=1494 rtt=2.2 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45506 seq=1495 rtt=2.0 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45507 seq=1496 rtt=1.8 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45508 seq=1497 rtt=1.6 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45509 seq=1498 rtt=1.4 ms
len=48 ip=203.0.113.2 ttl=64 DF id=45510 seq=1499 rtt=1.2 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> udp` with the copy as `<lab-dir>`. It regenerates `out/udp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
