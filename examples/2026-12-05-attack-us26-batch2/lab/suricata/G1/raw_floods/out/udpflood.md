# udpflood.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:52:54Z; regenerate with: cyberlab doc <lab> udpflood.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:52:53Z |
| Frames | 324 (ether, pcap) |
| Duration | 4.753505 seconds (first packet 2026-12-05 20:52:35.459141 UTC) |
| Size | 22886 bytes |
| SHA-256 | `66d03249f449c49fd9b12f83eb6a37683b06af66d0e71cee6764be56bf503ce8` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::200a:35ff:feab:c686"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::587d:feff:feb4:4f67"]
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
| Client | `198.51.100.3` | `2e:87:6c:d7:68:56` | `generator` (`g1suri-dosgen:test`) | 300 | 0 | Docker, while the lab ran |
| Server | `198.51.100.2` | — | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 0 | 300 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::200a:35ff:feab:c686` | `22:0a:35:ab:c6:86` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::587d:feff:feb4:4f67` | `5a:7d:fe:b4:4f:67` | — | 12 | 0 | Docker, while the lab ran |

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
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;200a#58;35ff#58;feab#58;c686
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;587d#58;feff#58;feb4#58;4f67
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.169 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.226 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.419 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.447 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.615 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [7] 0.670 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.672 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [9] 0.866 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.870 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [11] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [12] 1.116 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [13] 1.316 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [14] 1.445 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.891 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 2.089 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.188 s UDP 1845 → 80 Len=0
  p0->>p1: [19] 2.191 s UDP 1846 → 80 Len=0
  p0->>p1: [20] 2.194 s UDP 1847 → 80 Len=0
  p0->>p1: [21] 2.197 s UDP 1848 → 80 Len=0
  p0->>p1: [22] 2.200 s UDP 1849 → 80 Len=0
  p0->>p1: [23] 2.203 s UDP 1850 → 80 Len=0
  p0->>p1: [24] 2.206 s UDP 1851 → 80 Len=0
  p0->>p1: [25] 2.209 s UDP 1852 → 80 Len=0
  p0->>p1: [26] 2.212 s UDP 1853 → 80 Len=0
  p0->>p1: [27] 2.215 s UDP 1854 → 80 Len=0
  p0->>p1: [28] 2.218 s UDP 1855 → 80 Len=0
  p0->>p1: [29] 2.221 s UDP 1856 → 80 Len=0
  p0->>p1: [30] 2.224 s UDP 1857 → 80 Len=0
  Note over p0,p1: 294 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6"]
  y-axis "frames"
  bar [2, 1, 2, 3, 3, 1, 1, 2, 0, 1, 6, 65, 68, 65, 66, 33, 0, 1, 1, 0, 1, 1, 0, 1]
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
eth                                      frames:324 bytes:17678
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:300 bytes:12600
    udp                                  frames:300 bytes:12600
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2               0 0 bytes       300 12 kB         300 12 kB         2.187647000         0.9075
```

Packets (first 40 of 324) (`tshark -n -r udpflood.pcap`):

```text
    1   0.000000 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.168557 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 6.8.6.c.b.a.e.f.f.f.5.3 …
    3   0.225880 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.419249 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 6.8.6.c.b.a.e.f.f.f.5.3 …
    5   0.447499 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.615406 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.6.f.4.4.b.e.f.f.f.e.f …
    7   0.670253 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 6.8.6.c.b.a.e.f.f.f.5.3 …
    8   0.672442 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    9   0.866048 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.6.f.4.4.b.e.f.f.f.e.f …
   10   0.870269 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::200a:35ff:feab:c686 PTR, cache flush dgx-spark.local SRV, cac …
   11   0.999655 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   12   1.116319 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.6.f.4.4.b.e.f.f.f.e.f …
   13   1.316169 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::587d:feff:feb4:4f67 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.444648 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   15   1.447783 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.891405 fe80::587d:feff:feb4:4f67 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   2.089241 fe80::200a:35ff:feab:c686 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::200a:35ff:feab:c686 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.187647 198.51.100.3 → 198.51.100.2 UDP 42 1845 → 80 Len=0
   19   2.190709 198.51.100.3 → 198.51.100.2 UDP 42 1846 → 80 Len=0
   20   2.193737 198.51.100.3 → 198.51.100.2 UDP 42 1847 → 80 Len=0
   21   2.196753 198.51.100.3 → 198.51.100.2 UDP 42 1848 → 80 Len=0
   22   2.199769 198.51.100.3 → 198.51.100.2 UDP 42 1849 → 80 Len=0
   23   2.202786 198.51.100.3 → 198.51.100.2 UDP 42 1850 → 80 Len=0
   24   2.205819 198.51.100.3 → 198.51.100.2 UDP 42 1851 → 80 Len=0
   25   2.208839 198.51.100.3 → 198.51.100.2 UDP 42 1852 → 80 Len=0
   26   2.211853 198.51.100.3 → 198.51.100.2 UDP 42 1853 → 80 Len=0
   27   2.214866 198.51.100.3 → 198.51.100.2 UDP 42 1854 → 80 Len=0
   28   2.217878 198.51.100.3 → 198.51.100.2 UDP 42 1855 → 80 Len=0
   29   2.220892 198.51.100.3 → 198.51.100.2 UDP 42 1856 → 80 Len=0
   30   2.223916 198.51.100.3 → 198.51.100.2 UDP 42 1857 → 80 Len=0
   31   2.226932 198.51.100.3 → 198.51.100.2 UDP 42 1858 → 80 Len=0
   32   2.229948 198.51.100.3 → 198.51.100.2 UDP 42 1859 → 80 Len=0
   33   2.232965 198.51.100.3 → 198.51.100.2 UDP 42 1860 → 80 Len=0
   34   2.235977 198.51.100.3 → 198.51.100.2 UDP 42 1861 → 80 Len=0
   35   2.238990 198.51.100.3 → 198.51.100.2 UDP 42 1862 → 80 Len=0
   36   2.242011 198.51.100.3 → 198.51.100.2 UDP 42 1863 → 80 Len=0
   37   2.245032 198.51.100.3 → 198.51.100.2 UDP 42 1864 → 80 Len=0
   38   2.248052 198.51.100.3 → 198.51.100.2 UDP 42 1865 → 80 Len=0
   39   2.251070 198.51.100.3 → 198.51.100.2 UDP 42 1866 → 80 Len=0
   40   2.254086 198.51.100.3 → 198.51.100.2 UDP 42 1867 → 80 Len=0
… 284 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## udpflood.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport==80 && ip.dst==198.51.100.2", "min": 250, "claim": "a UDP flood of >=250 datagrams to the victim :80"},
  {"filter": "icmp.type==3", "max": 0, "claim": "sink absorbs UDP: no ICMP port-unreachable"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 324 frames (1..20000)
- PASS 'udp.dstport==80 && ip.dst==198.51.100.2' matches 300 frame(s), expected 250..∞ [claim: a UDP flood of >=250 datagrams to the victim :80]
- PASS 'icmp.type==3' matches 0 frame(s), expected 0..0 [claim: sink absorbs UDP: no ICMP port-unreachable]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode udpflood"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/udpflood.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/udpflood.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> udpflood`
- **Environment:** `MODE=udpflood`, `PCAP=udpflood`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/udpflood.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh udpflood 198.51.100.2` |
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

Generator output (last 6 lines of [`udpflood.generator.log`](udpflood.generator.log)):

```text

--- 198.51.100.2 hping statistic ---
300 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
HPING 198.51.100.2 (eth0 198.51.100.2): udp mode set, 28 headers + 0 data bytes
flood_driver mode=udpflood done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> udpflood` with the copy as `<lab-dir>`. It regenerates `out/udpflood.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
