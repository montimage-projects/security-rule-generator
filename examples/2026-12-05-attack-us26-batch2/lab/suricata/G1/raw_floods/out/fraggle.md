# fraggle.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:53:17Z; regenerate with: cyberlab doc <lab> fraggle.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:53:16Z |
| Frames | 324 (ether, pcap) |
| Duration | 3.781460 seconds (first packet 2026-12-05 20:52:58.396280 UTC) |
| Size | 22744 bytes |
| SHA-256 | `72c09282966d3943d2866467e318c5e8ff0d140adc6fc5e4d8be10e4c7851820` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::64dc:6ff:fe0c:f0ad"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::28b4:f2ff:fe56:977d"]
  end
  n0 -- "300 frames" --> n1
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `4a:0c:4a:62:da:08` | `generator` (`g1suri-dosgen:test`) | 300 | 0 | Docker, while the lab ran |
| Server | `198.51.100.2` | — | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 0 | 300 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::64dc:6ff:fe0c:f0ad` | `66:dc:06:0c:f0:ad` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::28b4:f2ff:fe56:977d` | `2a:b4:f2:56:97:7d` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 324 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;64dc#58;6ff#58;fe0c#58;f0ad
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;28b4#58;f2ff#58;fe56#58;977d
  p2->>p3: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [2] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [3] 0.018 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.019 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.038 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.038 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [7] 0.268 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.268 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.519 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.519 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.720 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.720 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.030 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [14] 1.030 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [15] 1.039 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.039 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [17] 1.751 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.751 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 1.903 s UDP 2042 → 19 Len=0
  p0->>p1: [20] 1.907 s UDP 2043 → 19 Len=0
  p0->>p1: [21] 1.910 s UDP 2044 → 19 Len=0
  p0->>p1: [22] 1.913 s UDP 2045 → 19 Len=0
  p0->>p1: [23] 1.916 s UDP 2046 → 19 Len=0
  p0->>p1: [24] 1.919 s UDP 2047 → 19 Len=0
  p0->>p1: [25] 1.922 s UDP 2048 → 19 Len=0
  p0->>p1: [26] 1.925 s UDP 2049 → 19 Len=0
  p0->>p1: [27] 1.928 s UDP 2050 → 19 Len=0
  p0->>p1: [28] 1.931 s UDP 2051 → 19 Len=0
  p0->>p1: [29] 1.934 s UDP 2052 → 19 Len=0
  p0->>p1: [30] 1.937 s UDP 2053 → 19 Len=0
  Note over p0,p1: 294 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6"]
  y-axis "frames"
  bar [6, 2, 2, 2, 0, 4, 0, 0, 2, 32, 66, 66, 66, 66, 4, 4, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 300
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:324 bytes:17536
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:300 bytes:12600
    udp                                  frames:300 bytes:12600
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2               0 0 bytes       300 12 kB         300 12 kB         1.903472000         0.9084
```

Packets (first 40 of 324) (`tshark -n -r fraggle.pcap`):

```text
    1   0.000000 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.000060 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    3   0.018317 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.a.0.f.c.0.e.f.f.f.6.0. …
    4   0.018521 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.7.9.6.5.e.f.f.f.2.f …
    5   0.037829 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.037854 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.268439 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.a.0.f.c.0.e.f.f.f.6.0. …
    8   0.268475 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.7.9.6.5.e.f.f.f.2.f …
    9   0.519448 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.a.0.f.c.0.e.f.f.f.6.0. …
   10   0.519486 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.7.9.6.5.e.f.f.f.2.f …
   11   0.720308 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::64dc:6ff:fe0c:f0ad PTR, cache flush dgx-spark.local SRV, cache …
   12   0.720344 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::28b4:f2ff:fe56:977d PTR, cache flush dgx-spark.local SRV, cac …
   13   1.029928 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   14   1.029966 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.039095 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.039115 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   17   1.750920 fe80::64dc:6ff:fe0c:f0ad → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::64dc:6ff:fe0c:f0ad PTR, cache flush dgx-spark.local SRV, cache …
   18   1.750976 fe80::28b4:f2ff:fe56:977d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::28b4:f2ff:fe56:977d PTR, cache flush dgx-spark.local SRV, cac …
   19   1.903472 198.51.100.3 → 198.51.100.2 UDP 42 2042 → 19 Len=0
   20   1.906507 198.51.100.3 → 198.51.100.2 UDP 42 2043 → 19 Len=0
   21   1.909633 198.51.100.3 → 198.51.100.2 UDP 42 2044 → 19 Len=0
   22   1.912661 198.51.100.3 → 198.51.100.2 UDP 42 2045 → 19 Len=0
   23   1.915677 198.51.100.3 → 198.51.100.2 UDP 42 2046 → 19 Len=0
   24   1.918693 198.51.100.3 → 198.51.100.2 UDP 42 2047 → 19 Len=0
   25   1.921718 198.51.100.3 → 198.51.100.2 UDP 42 2048 → 19 Len=0
   26   1.924745 198.51.100.3 → 198.51.100.2 UDP 42 2049 → 19 Len=0
   27   1.927777 198.51.100.3 → 198.51.100.2 UDP 42 2050 → 19 Len=0
   28   1.930811 198.51.100.3 → 198.51.100.2 UDP 42 2051 → 19 Len=0
   29   1.933844 198.51.100.3 → 198.51.100.2 UDP 42 2052 → 19 Len=0
   30   1.936865 198.51.100.3 → 198.51.100.2 UDP 42 2053 → 19 Len=0
   31   1.939877 198.51.100.3 → 198.51.100.2 UDP 42 2054 → 19 Len=0
   32   1.942896 198.51.100.3 → 198.51.100.2 UDP 42 2055 → 19 Len=0
   33   1.945967 198.51.100.3 → 198.51.100.2 UDP 42 2056 → 19 Len=0
   34   1.949058 198.51.100.3 → 198.51.100.2 UDP 42 2057 → 19 Len=0
   35   1.952136 198.51.100.3 → 198.51.100.2 UDP 42 2058 → 19 Len=0
   36   1.955215 198.51.100.3 → 198.51.100.2 UDP 42 2059 → 19 Len=0
   37   1.958294 198.51.100.3 → 198.51.100.2 UDP 42 2060 → 19 Len=0
   38   1.961340 198.51.100.3 → 198.51.100.2 UDP 42 2061 → 19 Len=0
   39   1.964364 198.51.100.3 → 198.51.100.2 UDP 42 2062 → 19 Len=0
   40   1.967405 198.51.100.3 → 198.51.100.2 UDP 42 2063 → 19 Len=0
… 284 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## fraggle.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport==19 && ip.dst==198.51.100.2", "min": 250, "claim": "a Fraggle UDP flood of >=250 to chargen/19"},
  {"filter": "icmp.type==3", "max": 0, "claim": "sink absorbs UDP/19: no ICMP port-unreachable"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 324 frames (1..20000)
- PASS 'udp.dstport==19 && ip.dst==198.51.100.2' matches 300 frame(s), expected 250..∞ [claim: a Fraggle UDP flood of >=250 to chargen/19]
- PASS 'icmp.type==3' matches 0 frame(s), expected 0..0 [claim: sink absorbs UDP/19: no ICMP port-unreachable]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode fraggle"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/fraggle.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/fraggle.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> fraggle`
- **Environment:** `MODE=fraggle`, `PCAP=fraggle`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/fraggle.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh fraggle 198.51.100.2` |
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

Generator output (last 6 lines of [`fraggle.generator.log`](fraggle.generator.log)):

```text

--- 198.51.100.2 hping statistic ---
300 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
HPING 198.51.100.2 (eth0 198.51.100.2): udp mode set, 28 headers + 0 data bytes
flood_driver mode=fraggle done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> fraggle` with the copy as `<lab-dir>`. It regenerates `out/fraggle.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
