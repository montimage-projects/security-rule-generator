# smurf.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:53:38Z; regenerate with: cyberlab doc <lab> smurf.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:53:37Z |
| Frames | 624 (ether, pcap) |
| Duration | 4.509294 seconds (first packet 2026-12-05 20:53:20.706347 UTC) |
| Size | 40286 bytes |
| SHA-256 | `5d7e9a99c1e4e0cccbae4573e0fa03e579c8f9f174917e137df56e5cfc921617` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.3`** (lab service `generator`, `g1suri-dosgen:test`) talks to **Server `198.51.100.2`** (lab service `victim`, `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.3<br/>service generator<br/>g1suri-dosgen:test"]
    n1["Server<br/>198.51.100.2<br/>service victim<br/>nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::840b:6cff:fe8b:2b08"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::a4b7:92ff:fe97:4899"]
  end
  n0 -- "300 frames" --> n1
  n1 -- "300 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `52:d6:fc:4b:79:bb` | `generator` (`g1suri-dosgen:test`) | 300 | 300 | Docker, while the lab ran |
| Server | `198.51.100.2` | `22:b2:73:78:56:b6` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 300 | 300 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::840b:6cff:fe8b:2b08` | `86:0b:6c:8b:2b:08` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::a4b7:92ff:fe97:4899` | `a6:b7:92:97:48:99` | — | 12 | 0 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.2` (`victim`), `198.51.100.3` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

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

30 of 624 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;840b#58;6cff#58;fe8b#58;2b08
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;a4b7#58;92ff#58;fe97#58;4899
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.172 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [3] 0.191 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [4] 0.231 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [5] 0.363 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.422 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [7] 0.423 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.614 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.673 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.864 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.873 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [12] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [13] 1.064 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [14] 1.191 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.454 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.644 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p0->>p1: [17] 1.948 s ICMP Echo (ping) request  id=0x0800, seq=0/0, ttl=64
  p1-->>p0: [18] 1.949 s ICMP Echo (ping) reply    id=0x0800, seq=0/0, ttl=64 (re…
  p0->>p1: [19] 1.952 s ICMP Echo (ping) request  id=0x0800, seq=256/1, ttl=64
  p1-->>p0: [20] 1.952 s ICMP Echo (ping) reply    id=0x0800, seq=256/1, ttl=64 (…
  p0->>p1: [21] 1.955 s ICMP Echo (ping) request  id=0x0800, seq=512/2, ttl=64
  p1-->>p0: [22] 1.955 s ICMP Echo (ping) reply    id=0x0800, seq=512/2, ttl=64 (…
  p0->>p1: [23] 1.958 s ICMP Echo (ping) request  id=0x0800, seq=768/3, ttl=64
  p1-->>p0: [24] 1.958 s ICMP Echo (ping) reply    id=0x0800, seq=768/3, ttl=64 (…
  p0->>p1: [25] 1.961 s ICMP Echo (ping) request  id=0x0800, seq=1024/4, ttl=64
  p1-->>p0: [26] 1.961 s ICMP Echo (ping) reply    id=0x0800, seq=1024/4, ttl=64 …
  p0->>p1: [27] 1.964 s ICMP Echo (ping) request  id=0x0800, seq=1280/5, ttl=64
  p1-->>p0: [28] 1.964 s ICMP Echo (ping) reply    id=0x0800, seq=1280/5, ttl=64 …
  p0->>p1: [29] 1.967 s ICMP Echo (ping) request  id=0x0800, seq=1536/6, ttl=64
  p1-->>p0: [30] 1.967 s ICMP Echo (ping) reply    id=0x0800, seq=1536/6, ttl=64 …
  Note over p0,p1: 594 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4"]
  y-axis "frames"
  bar [3, 2, 2, 2, 2, 3, 0, 1, 1, 34, 135, 133, 132, 132, 36, 2, 0, 0, 1, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ICMP" : 600
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:624 bytes:30278
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:600 bytes:25200
    icmp                                 frames:600 bytes:25200
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2             300 12 kB         300 12 kB         600 25 kB         1.948477000         0.9049
```

Packets (first 40 of 624) (`tshark -n -r smurf.pcap`):

```text
    1   0.000000 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.171805 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.b.2.b.8.e.f.f.f.c.6 …
    3   0.190999 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    4   0.231210 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    5   0.363250 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.9.8.4.7.9.e.f.f.f.2.9 …
    6   0.421600 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    7   0.422718 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.b.2.b.8.e.f.f.f.c.6 …
    8   0.613684 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.9.8.4.7.9.e.f.f.f.2.9 …
    9   0.673133 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.b.2.b.8.e.f.f.f.c.6 …
   10   0.863919 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.9.8.4.7.9.e.f.f.f.2.9 …
   11   0.873177 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::840b:6cff:fe8b:2b08 PTR, cache flush dgx-spark.local SRV, cac …
   12   1.000689 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.064344 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::a4b7:92ff:fe97:4899 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.191369 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.453575 fe80::840b:6cff:fe8b:2b08 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   16   1.644350 fe80::a4b7:92ff:fe97:4899 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   1.948477 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=0/0, ttl=64
   18   1.948503 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=0/0, ttl=64 (request in 17)
   19   1.951567 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=256/1, ttl=64
   20   1.951588 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=256/1, ttl=64 (request in 19)
   21   1.954645 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=512/2, ttl=64
   22   1.954660 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=512/2, ttl=64 (request in 21)
   23   1.957697 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=768/3, ttl=64
   24   1.957706 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=768/3, ttl=64 (request in 23)
   25   1.960723 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=1024/4, ttl=64
   26   1.960728 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=1024/4, ttl=64 (request in 25)
   27   1.963756 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=1280/5, ttl=64
   28   1.963764 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=1280/5, ttl=64 (request in 27)
   29   1.966798 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=1536/6, ttl=64
   30   1.966808 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=1536/6, ttl=64 (request in 29)
   31   1.969829 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=1792/7, ttl=64
   32   1.969835 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=1792/7, ttl=64 (request in 31)
   33   1.972850 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=2048/8, ttl=64
   34   1.972854 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=2048/8, ttl=64 (request in 33)
   35   1.975878 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=2304/9, ttl=64
   36   1.975888 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=2304/9, ttl=64 (request in 35)
   37   1.978909 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=2560/10, ttl=64
   38   1.978914 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=2560/10, ttl=64 (request in 37)
   39   1.981932 198.51.100.3 → 198.51.100.2 ICMP 42 Echo (ping) request  id=0x0800, seq=2816/11, ttl=64
   40   1.981936 198.51.100.2 → 198.51.100.3 ICMP 42 Echo (ping) reply    id=0x0800, seq=2816/11, ttl=64 (request in 39)
… 584 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## smurf.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "icmp.type==8 && ip.dst==198.51.100.2", "min": 250, "claim": "an ICMP echo-request flood (Smurf payload) of >=250 to the victim"},
  {"filter": "icmp.type==0 && ip.src==198.51.100.2", "min": 1, "claim": "the victim answers with ICMP echo-reply"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 624 frames (1..20000)
- PASS 'icmp.type==8 && ip.dst==198.51.100.2' matches 300 frame(s), expected 250..∞ [claim: an ICMP echo-request flood (Smurf payload) of >=250 to the victim]
- PASS 'icmp.type==0 && ip.src==198.51.100.2' matches 300 frame(s), expected 1..∞ [claim: the victim answers with ICMP echo-reply]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode smurf"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/smurf.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/smurf.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> smurf`
- **Environment:** `MODE=smurf`, `PCAP=smurf`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/smurf.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh smurf 198.51.100.2` |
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

Generator output (last 15 lines of [`smurf.generator.log`](smurf.generator.log)):

```text
len=28 ip=198.51.100.2 ttl=64 id=52674 icmp_seq=286 rtt=1.1 ms
len=28 ip=198.51.100.2 ttl=64 id=52676 icmp_seq=287 rtt=1.1 ms
len=28 ip=198.51.100.2 ttl=64 id=52679 icmp_seq=288 rtt=1.1 ms
len=28 ip=198.51.100.2 ttl=64 id=52680 icmp_seq=289 rtt=0.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52682 icmp_seq=290 rtt=0.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52684 icmp_seq=291 rtt=2.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52686 icmp_seq=292 rtt=2.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52689 icmp_seq=293 rtt=1.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52691 icmp_seq=294 rtt=2.0 ms
len=28 ip=198.51.100.2 ttl=64 id=52692 icmp_seq=295 rtt=0.9 ms
len=28 ip=198.51.100.2 ttl=64 id=52695 icmp_seq=296 rtt=0.9 ms
len=28 ip=198.51.100.2 ttl=64 id=52698 icmp_seq=297 rtt=2.9 ms
len=28 ip=198.51.100.2 ttl=64 id=52701 icmp_seq=298 rtt=1.9 ms
len=28 ip=198.51.100.2 ttl=64 id=52702 icmp_seq=299 rtt=0.8 ms
flood_driver mode=smurf done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> smurf` with the copy as `<lab-dir>`. It regenerates `out/smurf.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
