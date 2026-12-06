# land.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:00Z; regenerate with: cyberlab doc <lab> land.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:53:59Z |
| Frames | 84 (ether, pcap) |
| Duration | 3.846656 seconds (first packet 2026-12-05 20:53:42.173335 UTC) |
| Size | 9544 bytes |
| SHA-256 | `2b79343719278965d307c90b3cbb0fee12e8da405e3a8ba4b04fa8e1b0d1fafd` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Server `198.51.100.2`** (lab service `victim`, `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Server<br/>198.51.100.2<br/>service victim<br/>nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
    n1["Other (multicast)<br/>ff02::fb"]
    n2["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::6c47:7eff:fed6:3c9"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::9403:86ff:fe55:d795"]
  end
  n2 -- "12 frames" --> n1
  n3 -- "12 frames" --> n1
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Server | `198.51.100.2` | `52:72:e7:50:c3:0f` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 60 | 60 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::6c47:7eff:fed6:3c9` | `6e:47:7e:d6:03:c9` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::9403:86ff:fe55:d795` | `96:03:86:55:d7:95` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 84 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Server<br/>198.51.100.2
  participant p1 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;6c47#58;7eff#58;fed6#58;3c9
  participant p2 as Other (multicast)<br/>ff02#58;#58;fb
  participant p3 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;9403#58;86ff#58;fe55#58;d795
  p1->>p2: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p1->>p2: [2] 0.017 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [3] 0.037 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p3->>p2: [4] 0.065 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p3->>p2: [5] 0.082 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [6] 0.101 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p1->>p2: [7] 0.268 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [8] 0.333 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p1->>p2: [9] 0.518 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p3->>p2: [10] 0.584 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p1->>p2: [11] 0.718 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [12] 0.784 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p1->>p2: [13] 1.032 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p1->>p2: [14] 1.037 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p3->>p2: [15] 1.096 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p3->>p2: [16] 1.101 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p1->>p2: [17] 1.749 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p3->>p2: [18] 1.816 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0-->>p0: [19] 1.833 s TCP 80 → 80 [SYN]
  p0-->>p0: [20] 1.854 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [21] 1.874 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [22] 1.894 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [23] 1.914 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [24] 1.934 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [25] 1.954 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [26] 1.974 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [27] 1.994 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [28] 2.014 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [29] 2.034 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  p0-->>p0: [30] 2.054 s TCP [TCP Port numbers reused] 80 → 80 [SYN]
  Note over p0,p1: 54 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8"]
  y-axis "frames"
  bar [6, 2, 2, 2, 0, 4, 0, 0, 1, 10, 10, 10, 10, 10, 10, 5, 0, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 60
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:84 bytes:8176
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:60 bytes:3240
    tcp                                  frames:60 bytes:3240
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.2         <-> 198.51.100.2               0 0 bytes        60 3240 bytes      60 3240 bytes     1.833467000         1.1852
```

Packets (first 40 of 84) (`tshark -n -r land.pcap`):

```text
    1   0.000000 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.017114 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.c.3.0.6.d.e.f.f.f.e.7. …
    3   0.036519 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    4   0.064517 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    5   0.081913 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.9.7.d.5.5.e.f.f.f.6.8 …
    6   0.101261 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.267970 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.c.3.0.6.d.e.f.f.f.e.7. …
    8   0.332994 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.9.7.d.5.5.e.f.f.f.6.8 …
    9   0.517858 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.c.3.0.6.d.e.f.f.f.e.7. …
   10   0.583945 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.9.7.d.5.5.e.f.f.f.6.8 …
   11   0.717848 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::6c47:7eff:fed6:3c9 PTR, cache flush dgx-spark.local SRV, cache …
   12   0.784190 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::9403:86ff:fe55:d795 PTR, cache flush dgx-spark.local SRV, cac …
   13   1.031715 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   14   1.036860 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.096107 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   16   1.101231 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   17   1.748850 fe80::6c47:7eff:fed6:3c9 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::6c47:7eff:fed6:3c9 PTR, cache flush dgx-spark.local SRV, cache …
   18   1.815642 fe80::9403:86ff:fe55:d795 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::9403:86ff:fe55:d795 PTR, cache flush dgx-spark.local SRV, cac …
   19   1.833467 198.51.100.2 → 198.51.100.2 TCP 54 80 → 80 [SYN] Seq=0 Win=512 Len=0
   20   1.853563 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   21   1.873649 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   22   1.893717 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   23   1.913803 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   24   1.933886 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   25   1.953977 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   26   1.974074 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   27   1.994177 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   28   2.014295 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   29   2.034373 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   30   2.054428 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   31   2.074490 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   32   2.094584 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   33   2.114678 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   34   2.134782 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   35   2.154871 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   36   2.174952 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   37   2.195047 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   38   2.215143 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   39   2.235252 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
   40   2.255371 198.51.100.2 → 198.51.100.2 TCP 54 [TCP Port numbers reused] 80 → 80 [SYN] Seq=0 Win=512 Len=0
… 44 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## land.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ip.src==198.51.100.2 && ip.dst==198.51.100.2 && tcp.flags.syn==1", "min": 40, "claim": "a LAND flood: >=40 SYNs with src IP == dst IP == victim"},
  {"filter": "tcp.srcport==80 && tcp.dstport==80", "min": 40, "claim": "src port == dst port (80)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 84 frames (1..20000)
- PASS 'ip.src==198.51.100.2 && ip.dst==198.51.100.2 && tcp.flags.syn==1' matches 60 frame(s), expected 40..∞ [claim: a LAND flood: >=40 SYNs with src IP == dst IP == victim]
- PASS 'tcp.srcport==80 && tcp.dstport==80' matches 60 frame(s), expected 40..∞ [claim: src port == dst port (80)]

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

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> land`
- **Environment:** `MODE=land`, `PCAP=land`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/land.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh land 198.51.100.2` |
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

Generator output (last 15 lines of [`land.generator.log`](land.generator.log)):

```text
DUP! len=40 ip=198.51.100.2 ttl=64 id=8829 sport=80 flags=S seq=0 win=512 rtt=924.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=29809 sport=80 flags=S seq=0 win=512 rtt=944.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=31600 sport=80 flags=S seq=0 win=512 rtt=965.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=34193 sport=80 flags=S seq=0 win=512 rtt=985.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=24341 sport=80 flags=S seq=0 win=512 rtt=1004.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=50719 sport=80 flags=S seq=0 win=512 rtt=1024.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=41643 sport=80 flags=S seq=0 win=512 rtt=1044.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=13056 sport=80 flags=S seq=0 win=512 rtt=1064.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=55444 sport=80 flags=S seq=0 win=512 rtt=1085.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=34095 sport=80 flags=S seq=0 win=512 rtt=1105.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=56250 sport=80 flags=S seq=0 win=512 rtt=1127.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=18448 sport=80 flags=S seq=0 win=512 rtt=1146.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=10494 sport=80 flags=S seq=0 win=512 rtt=1166.8 ms
DUP! len=40 ip=198.51.100.2 ttl=64 id=1145 sport=80 flags=S seq=0 win=512 rtt=1187.8 ms
flood_driver mode=land done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> land` with the copy as `<lab-dir>`. It regenerates `out/land.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
