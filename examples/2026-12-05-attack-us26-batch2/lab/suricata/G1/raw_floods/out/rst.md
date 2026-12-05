# rst.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:52:32Z; regenerate with: cyberlab doc <lab> rst.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:52:31Z |
| Frames | 324 (ether, pcap) |
| Duration | 4.241246 seconds (first packet 2026-12-05 20:52:13.186107 UTC) |
| Size | 26344 bytes |
| SHA-256 | `0e7ebf52ca5ffda29c0393768195fe95df42b2baaf7b994ecaf737ca9dd4ed8d` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::f084:49ff:fe76:d408"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::24ab:94ff:fef7:215b"]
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
| Client | `198.51.100.3` | `aa:3a:08:11:44:b3` | `generator` (`g1suri-dosgen:test`) | 300 | 0 | Docker, while the lab ran |
| Server | `198.51.100.2` | — | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 0 | 300 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::f084:49ff:fe76:d408` | `f2:84:49:76:d4:08` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::24ab:94ff:fef7:215b` | `26:ab:94:f7:21:5b` | — | 12 | 0 | Docker, while the lab ran |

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
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;f084#58;49ff#58;fe76#58;d408
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;24ab#58;94ff#58;fef7#58;215b
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.017 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [3] 0.019 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [4] 0.270 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.321 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.338 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [7] 0.340 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [8] 0.520 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.590 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.721 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [11] 0.840 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [13] 1.041 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [14] 1.098 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.321 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.419 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.791 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.132 s TCP 1693 → 80 [RST]
  p0->>p1: [19] 2.135 s TCP 1694 → 80 [RST]
  p0->>p1: [20] 2.138 s TCP 1695 → 80 [RST]
  p0->>p1: [21] 2.141 s TCP 1696 → 80 [RST]
  p4->>p3: [22] 2.141 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [23] 2.144 s TCP 1697 → 80 [RST]
  p0->>p1: [24] 2.147 s TCP 1698 → 80 [RST]
  p0->>p1: [25] 2.150 s TCP 1699 → 80 [RST]
  p0->>p1: [26] 2.153 s TCP 1700 → 80 [RST]
  p0->>p1: [27] 2.156 s TCP 1701 → 80 [RST]
  p0->>p1: [28] 2.159 s TCP 1702 → 80 [RST]
  p0->>p1: [29] 2.162 s TCP 1703 → 80 [RST]
  p0->>p1: [30] 2.165 s TCP 1704 → 80 [RST]
  Note over p0,p1: 294 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2"]
  y-axis "frames"
  bar [3, 4, 2, 1, 1, 3, 1, 1, 1, 0, 24, 65, 67, 65, 66, 16, 1, 1, 0, 1, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 300
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:324 bytes:21136
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:300 bytes:16200
    tcp                                  frames:300 bytes:16200
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2               0 0 bytes       300 16 kB         300 16 kB         2.131689000         0.9091
```

Packets (first 40 of 324) (`tshark -n -r rst.pcap`):

```text
    1   0.000000 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.017159 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    3   0.019288 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.4.d.6.7.e.f.f.f.9.4 …
    4   0.269901 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.4.d.6.7.e.f.f.f.9.4 …
    5   0.320616 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.337810 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    7   0.340010 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.5.1.2.7.f.e.f.f.f.4.9 …
    8   0.520359 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.0.4.d.6.7.e.f.f.f.9.4 …
    9   0.590092 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.5.1.2.7.f.e.f.f.f.4.9 …
   10   0.720874 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::f084:49ff:fe76:d408 PTR, cache flush dgx-spark.local SRV, cac …
   11   0.840348 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.5.1.2.7.f.e.f.f.f.4.9 …
   12   1.000808 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.041118 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::24ab:94ff:fef7:215b PTR, cache flush dgx-spark.local SRV, cac …
   14   1.098294 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.320816 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.419440 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.790795 fe80::f084:49ff:fe76:d408 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::f084:49ff:fe76:d408 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.131689 198.51.100.3 → 198.51.100.2 TCP 54 1693 → 80 [RST] Seq=1 Win=512 Len=0
   19   2.134751 198.51.100.3 → 198.51.100.2 TCP 54 1694 → 80 [RST] Seq=1 Win=512 Len=0
   20   2.137796 198.51.100.3 → 198.51.100.2 TCP 54 1695 → 80 [RST] Seq=1 Win=512 Len=0
   21   2.140837 198.51.100.3 → 198.51.100.2 TCP 54 1696 → 80 [RST] Seq=1 Win=512 Len=0
   22   2.141113 fe80::24ab:94ff:fef7:215b → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::24ab:94ff:fef7:215b PTR, cache flush dgx-spark.local SRV, cac …
   23   2.143894 198.51.100.3 → 198.51.100.2 TCP 54 1697 → 80 [RST] Seq=1 Win=512 Len=0
   24   2.146947 198.51.100.3 → 198.51.100.2 TCP 54 1698 → 80 [RST] Seq=1 Win=512 Len=0
   25   2.149996 198.51.100.3 → 198.51.100.2 TCP 54 1699 → 80 [RST] Seq=1 Win=512 Len=0
   26   2.153050 198.51.100.3 → 198.51.100.2 TCP 54 1700 → 80 [RST] Seq=1 Win=512 Len=0
   27   2.156102 198.51.100.3 → 198.51.100.2 TCP 54 1701 → 80 [RST] Seq=1 Win=512 Len=0
   28   2.159151 198.51.100.3 → 198.51.100.2 TCP 54 1702 → 80 [RST] Seq=1 Win=512 Len=0
   29   2.162209 198.51.100.3 → 198.51.100.2 TCP 54 1703 → 80 [RST] Seq=1 Win=512 Len=0
   30   2.165261 198.51.100.3 → 198.51.100.2 TCP 54 1704 → 80 [RST] Seq=1 Win=512 Len=0
   31   2.168303 198.51.100.3 → 198.51.100.2 TCP 54 1705 → 80 [RST] Seq=1 Win=512 Len=0
   32   2.171344 198.51.100.3 → 198.51.100.2 TCP 54 1706 → 80 [RST] Seq=1 Win=512 Len=0
   33   2.174394 198.51.100.3 → 198.51.100.2 TCP 54 1707 → 80 [RST] Seq=1 Win=512 Len=0
   34   2.177455 198.51.100.3 → 198.51.100.2 TCP 54 1708 → 80 [RST] Seq=1 Win=512 Len=0
   35   2.180504 198.51.100.3 → 198.51.100.2 TCP 54 1709 → 80 [RST] Seq=1 Win=512 Len=0
   36   2.183553 198.51.100.3 → 198.51.100.2 TCP 54 1710 → 80 [RST] Seq=1 Win=512 Len=0
   37   2.186605 198.51.100.3 → 198.51.100.2 TCP 54 1711 → 80 [RST] Seq=1 Win=512 Len=0
   38   2.189660 198.51.100.3 → 198.51.100.2 TCP 54 1712 → 80 [RST] Seq=1 Win=512 Len=0
   39   2.192707 198.51.100.3 → 198.51.100.2 TCP 54 1713 → 80 [RST] Seq=1 Win=512 Len=0
   40   2.195728 198.51.100.3 → 198.51.100.2 TCP 54 1714 → 80 [RST] Seq=1 Win=512 Len=0
… 284 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## rst.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.reset==1 && ip.dst==198.51.100.2", "min": 250, "claim": "a TCP RST flood of >=250 to the victim"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 324 frames (1..20000)
- PASS 'tcp.flags.reset==1 && ip.dst==198.51.100.2' matches 300 frame(s), expected 250..∞ [claim: a TCP RST flood of >=250 to the victim]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode rst"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/rst.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/rst.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> rst`
- **Environment:** `MODE=rst`, `PCAP=rst`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/rst.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh rst 198.51.100.2` |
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

Generator output (last 6 lines of [`rst.generator.log`](rst.generator.log)):

```text
HPING 198.51.100.2 (eth0 198.51.100.2): R set, 40 headers + 0 data bytes

--- 198.51.100.2 hping statistic ---
300 packets transmitted, 0 packets received, 100% packet loss
round-trip min/avg/max = 0.0/0.0/0.0 ms
flood_driver mode=rst done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> rst` with the copy as `<lab-dir>`. It regenerates `out/rst.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
