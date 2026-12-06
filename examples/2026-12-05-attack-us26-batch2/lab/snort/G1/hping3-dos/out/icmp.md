# icmp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:27Z; regenerate with: cyberlab doc <lab> icmp.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:26Z |
| Frames | 1224 (ether, pcap) |
| Duration | 4.483276 seconds (first packet 2026-12-05 20:54:08.065702 UTC) |
| Size | 75086 bytes |
| SHA-256 | `4e56a37381328a90bc805ee47725a899f088d46bd9bd3ee8c80129b89d42f9f6` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Server `203.0.113.2`** (lab service `victim`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Server<br/>203.0.113.2<br/>service victim<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n1["Other (multicast)<br/>ff02::fb"]
    n2["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::a4b9:97ff:fe02:41bb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::18d4:daff:fef0:6437"]
  end
  n2 -- "12 frames" --> n1
  n3 -- "12 frames" --> n1
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Server | `203.0.113.2` | `52:62:93:eb:f2:16` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 1200 | 1200 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::a4b9:97ff:fe02:41bb` | `a6:b9:97:02:41:bb` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::18d4:daff:fef0:6437` | `1a:d4:da:f0:64:37` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 1224 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Server<br/>203.0.113.2
  participant p1 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;a4b9#58;97ff#58;fe02#58;41bb
  participant p2 as Other (multicast)<br/>ff02#58;#58;fb
  participant p3 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;18d4#58;daff#58;fef0#58;6437
  p1->>p2: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p1->>p2: [2] 0.142 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [3] 0.188 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p3->>p2: [4] 0.256 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p1->>p2: [5] 0.392 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [6] 0.398 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [7] 0.444 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p1->>p2: [8] 0.643 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [9] 0.648 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [10] 0.843 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [11] 0.898 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p1->>p2: [12] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p3->>p2: [13] 1.098 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [14] 1.257 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p1->>p2: [15] 1.381 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p3->>p2: [16] 1.636 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p0-->>p0: [17] 2.018 s ICMP Echo (ping) request  id=0x0700, seq=0/0, ttl=64
  p0-->>p0: [18] 2.018 s ICMP Echo (ping) request  id=0x0700, seq=256/1, ttl=64
  p0-->>p0: [19] 2.019 s ICMP Echo (ping) request  id=0x0700, seq=512/2, ttl=64
  p0-->>p0: [20] 2.019 s ICMP Echo (ping) request  id=0x0700, seq=768/3, ttl=64
  p0-->>p0: [21] 2.020 s ICMP Echo (ping) request  id=0x0700, seq=1024/4, ttl=64
  p0-->>p0: [22] 2.020 s ICMP Echo (ping) request  id=0x0700, seq=1280/5, ttl=64
  p0-->>p0: [23] 2.020 s ICMP Echo (ping) request  id=0x0700, seq=1536/6, ttl=64
  p0-->>p0: [24] 2.021 s ICMP Echo (ping) request  id=0x0700, seq=1792/7, ttl=64
  p0-->>p0: [25] 2.021 s ICMP Echo (ping) request  id=0x0700, seq=2048/8, ttl=64
  p0-->>p0: [26] 2.021 s ICMP Echo (ping) request  id=0x0700, seq=2304/9, ttl=64
  p0-->>p0: [27] 2.022 s ICMP Echo (ping) request  id=0x0700, seq=2560/10, ttl=64
  p0-->>p0: [28] 2.022 s ICMP Echo (ping) request  id=0x0700, seq=2816/11, ttl=64
  p0-->>p0: [29] 2.022 s ICMP Echo (ping) request  id=0x0700, seq=3072/12, ttl=64
  p0-->>p0: [30] 2.022 s ICMP Echo (ping) request  id=0x0700, seq=3328/13, ttl=64
  Note over p0,p1: 1194 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4"]
  y-axis "frames"
  bar [3, 3, 1, 2, 2, 2, 2, 0, 1, 0, 565, 605, 32, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ICMP" : 1200
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1224 bytes:55478
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:1200 bytes:50400
    icmp                                 frames:1200 bytes:50400
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.2          <-> 203.0.113.2                0 0 bytes      1200 50 kB        1200 50 kB         2.018118000         0.3919
```

Packets (first 40 of 1224) (`tshark -n -r icmp.pcap`):

```text
    1   0.000000 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.141811 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.b.1.4.2.0.e.f.f.f.7.9 …
    3   0.188325 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.255812 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    5   0.392489 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.b.1.4.2.0.e.f.f.f.7.9 …
    6   0.397790 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 7.3.4.6.0.f.e.f.f.f.a.d.4.d.8.1.0.0.0.0.0.0.0.0.0.0.0.0.0. …
    7   0.444381 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.643404 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.b.1.4.2.0.e.f.f.f.7.9 …
    9   0.647658 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 7.3.4.6.0.f.e.f.f.f.a.d.4.d.8.1.0.0.0.0.0.0.0.0.0.0.0.0.0. …
   10   0.842733 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::a4b9:97ff:fe02:41bb PTR, cache flush dgx-spark.local SRV, cac …
   11   0.898070 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY 7.3.4.6.0.f.e.f.f.f.a.d.4.d.8.1.0.0.0.0.0.0.0.0.0.0.0.0.0. …
   12   1.000247 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.098443 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::18d4:daff:fef0:6437 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.256582 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.380969 fe80::a4b9:97ff:fe02:41bb → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   16   1.636411 fe80::18d4:daff:fef0:6437 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   2.018118  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=0/0, ttl=64
   18   2.018472  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=256/1, ttl=64
   19   2.018835  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=512/2, ttl=64
   20   2.019187  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=768/3, ttl=64
   21   2.019518  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=1024/4, ttl=64
   22   2.019844  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=1280/5, ttl=64
   23   2.020173  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=1536/6, ttl=64
   24   2.020512  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=1792/7, ttl=64
   25   2.020831  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=2048/8, ttl=64
   26   2.021176  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=2304/9, ttl=64
   27   2.021525  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=2560/10, ttl=64
   28   2.021853  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=2816/11, ttl=64
   29   2.022174  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=3072/12, ttl=64
   30   2.022492  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=3328/13, ttl=64
   31   2.022824  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=3584/14, ttl=64
   32   2.023168  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=3840/15, ttl=64
   33   2.023485  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=4096/16, ttl=64
   34   2.023797  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=4352/17, ttl=64
   35   2.024108  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=4608/18, ttl=64
   36   2.024417  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=4864/19, ttl=64
   37   2.024764  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=5120/20, ttl=64
   38   2.025118  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=5376/21, ttl=64
   39   2.025457  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=5632/22, ttl=64
   40   2.025804  203.0.113.2 → 203.0.113.2  ICMP 42 Echo (ping) request  id=0x0700, seq=5888/23, ttl=64
… 1184 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## icmp.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "icmp.type==8 && ip.dst==203.0.113.2", "min": 800, "claim": "Smurf: >=800 ICMP echo requests directed at the victim"},
  {"filter": "icmp.type==8 && ip.src==203.0.113.2", "min": 800, "claim": "the echo requests are spoofed with the victim as source"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1224 frames (1..40000)
- PASS 'icmp.type==8 && ip.dst==203.0.113.2' matches 1200 frame(s), expected 800..∞ [claim: Smurf: >=800 ICMP echo requests directed at the victim]
- PASS 'icmp.type==8 && ip.src==203.0.113.2' matches 1200 frame(s), expected 800..∞ [claim: the echo requests are spoofed with the victim as source]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode icmp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/icmp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/icmp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> icmp`
- **Environment:** `MODE=icmp`, `PCAP=icmp`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/icmp.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py icmp` |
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

Generator output (last 6 lines of [`icmp.generator.log`](icmp.generator.log)):

```text
+ hping3 --icmp -a 203.0.113.2 -c 1200 -i u300 -d 0 203.0.113.2

--- 203.0.113.2 hping statistic ---
1200 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
HPING 203.0.113.2 (eth0 203.0.113.2): icmp mode set, 28 headers + 0 data bytes
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> icmp` with the copy as `<lab-dir>`. It regenerates `out/icmp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
