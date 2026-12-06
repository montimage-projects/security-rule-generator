# syn.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:26Z; regenerate with: cyberlab doc <lab> syn.pcap -->

, msfsyn.pcap, synack.pcap, rst.pcap, udpflood.pcap, fraggle.pcap, smurf.pcap, land.pcap - each a single-mode flood; benign.pcap - ordinary HTTP GETs + a few pings.

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:51:25Z |
| Frames | 924 (ether, pcap) |
| Duration | 4.679521 seconds (first packet 2026-12-05 20:51:07.777334 UTC) |
| Size | 69686 bytes |
| SHA-256 | `34d20f018b01f338278313a1237755b034336f9d7362efbbc1f428f1c413480f` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::5074:40ff:fe61:9f33"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::c44b:c8ff:fe10:5e45"]
  end
  n0 -- "600 frames" --> n1
  n1 -- "300 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `56:9a:1e:f0:23:e7` | `generator` (`g1suri-dosgen:test`) | 600 | 300 | Docker, while the lab ran |
| Server | `198.51.100.2` | `3e:f0:b1:ab:b3:a6` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 300 | 600 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::5074:40ff:fe61:9f33` | `52:74:40:61:9f:33` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::c44b:c8ff:fe10:5e45` | `c6:4b:c8:10:5e:45` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 924 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;5074#58;40ff#58;fe61#58;9f33
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;c44b#58;c8ff#58;fe10#58;5e45
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.143 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.191 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.394 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.592 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.639 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.645 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.842 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.845 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [11] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [12] 1.093 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [13] 1.292 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [14] 1.385 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.449 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.833 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 2.039 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.361 s TCP 2385 → 80 [SYN]
  p0->>p1: [20] 2.361 s TCP 2385 → 80 [RST]
  p0->>p1: [21] 2.364 s TCP 2386 → 80 [SYN]
  p0->>p1: [23] 2.364 s TCP 2386 → 80 [RST]
  p0->>p1: [24] 2.367 s TCP 2387 → 80 [SYN]
  p0->>p1: [26] 2.367 s TCP 2387 → 80 [RST]
  p0->>p1: [27] 2.370 s TCP 2388 → 80 [SYN]
  p0->>p1: [29] 2.370 s TCP 2388 → 80 [RST]
  p0->>p1: [30] 2.373 s TCP 2389 → 80 [SYN]
  p0->>p1: [32] 2.373 s TCP 2389 → 80 [RST]
  p0->>p1: [33] 2.376 s TCP 2390 → 80 [SYN]
  p0->>p1: [35] 2.376 s TCP 2390 → 80 [RST]
  p0->>p1: [36] 2.379 s TCP 2391 → 80 [SYN]
  Note over p0,p1: 894 more frame(s) not drawn, 300 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6"]
  y-axis "frames"
  bar [3, 1, 2, 2, 2, 2, 2, 1, 0, 1, 1, 39, 199, 192, 195, 196, 81, 2, 0, 1, 0, 1, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 900
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:924 bytes:54878
  ipv6                                   frames:24 bytes:5078
    udp                                  frames:24 bytes:5078
      mdns                               frames:24 bytes:5078
  ip                                     frames:900 bytes:49800
    tcp                                  frames:900 bytes:49800
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2             300 17 kB         600 32 kB         900 49 kB         2.360559000         0.9212
```

Packets (first 40 of 924) (`tshark -n -r syn.pcap`):

```text
    1   0.000000 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.143334 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.3.f.9.1.6.e.f.f.f.0.4 …
    3   0.191111 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.394096 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.3.f.9.1.6.e.f.f.f.0.4 …
    5   0.448498 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.591603 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.4.e.5.0.1.e.f.f.f.8.c …
    7   0.638961 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.645163 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 3.3.f.9.1.6.e.f.f.f.0.4 …
    9   0.841872 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.4.e.5.0.1.e.f.f.f.8.c …
   10   0.845117 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5074:40ff:fe61:9f33 PTR, cache flush dgx-spark.local SRV, cac …
   11   1.000486 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   12   1.092776 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 5.4.e.5.0.1.e.f.f.f.8.c …
   13   1.292056 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c44b:c8ff:fe10:5e45 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.384913 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   15   1.448530 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.833098 fe80::c44b:c8ff:fe10:5e45 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   2.038801 fe80::5074:40ff:fe61:9f33 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5074:40ff:fe61:9f33 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.360559 198.51.100.3 → 198.51.100.2 TCP 54 2385 → 80 [SYN] Seq=0 Win=512 Len=0
   19   2.360595 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2385 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   20   2.360610 198.51.100.3 → 198.51.100.2 TCP 54 2385 → 80 [RST] Seq=1 Win=0 Len=0
   21   2.363664 198.51.100.3 → 198.51.100.2 TCP 54 2386 → 80 [SYN] Seq=0 Win=512 Len=0
   22   2.363690 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2386 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   23   2.363699 198.51.100.3 → 198.51.100.2 TCP 54 2386 → 80 [RST] Seq=1 Win=0 Len=0
   24   2.366735 198.51.100.3 → 198.51.100.2 TCP 54 2387 → 80 [SYN] Seq=0 Win=512 Len=0
   25   2.366753 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2387 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   26   2.366761 198.51.100.3 → 198.51.100.2 TCP 54 2387 → 80 [RST] Seq=1 Win=0 Len=0
   27   2.369785 198.51.100.3 → 198.51.100.2 TCP 54 2388 → 80 [SYN] Seq=0 Win=512 Len=0
   28   2.369794 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2388 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   29   2.369798 198.51.100.3 → 198.51.100.2 TCP 54 2388 → 80 [RST] Seq=1 Win=0 Len=0
   30   2.372818 198.51.100.3 → 198.51.100.2 TCP 54 2389 → 80 [SYN] Seq=0 Win=512 Len=0
   31   2.372826 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2389 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   32   2.372830 198.51.100.3 → 198.51.100.2 TCP 54 2389 → 80 [RST] Seq=1 Win=0 Len=0
   33   2.375850 198.51.100.3 → 198.51.100.2 TCP 54 2390 → 80 [SYN] Seq=0 Win=512 Len=0
   34   2.375859 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2390 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   35   2.375862 198.51.100.3 → 198.51.100.2 TCP 54 2390 → 80 [RST] Seq=1 Win=0 Len=0
   36   2.378875 198.51.100.3 → 198.51.100.2 TCP 54 2391 → 80 [SYN] Seq=0 Win=512 Len=0
   37   2.378881 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2391 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   38   2.378884 198.51.100.3 → 198.51.100.2 TCP 54 2391 → 80 [RST] Seq=1 Win=0 Len=0
   39   2.381933 198.51.100.3 → 198.51.100.2 TCP 54 2392 → 80 [SYN] Seq=0 Win=512 Len=0
   40   2.381956 198.51.100.2 → 198.51.100.3 TCP 58 80 → 2392 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
… 884 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## syn.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80", "min": 250, "claim": "a TCP SYN flood of >=250 SYNs to the victim :80"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 924 frames (1..20000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80' matches 300 frame(s), expected 250..∞ [claim: a TCP SYN flood of >=250 SYNs to the victim :80]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode syn"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/syn.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/syn.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> syn`
- **Environment:** `MODE=syn`, `PCAP=syn`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/syn.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh syn 198.51.100.2` |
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

Generator output (last 15 lines of [`syn.generator.log`](syn.generator.log)):

```text
--- 198.51.100.2 hping statistic ---
300 packets transmitted, 300 packets received, 0% packet loss
round-trip min/avg/max = 0.0/1.0/2.1 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=289 win=64240 rtt=0.3 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=290 win=64240 rtt=1.2 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=291 win=64240 rtt=0.1 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=292 win=64240 rtt=1.1 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=293 win=64240 rtt=2.0 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=294 win=64240 rtt=0.9 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=295 win=64240 rtt=1.8 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=296 win=64240 rtt=0.7 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=297 win=64240 rtt=1.7 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=298 win=64240 rtt=0.9 ms
len=44 ip=198.51.100.2 ttl=64 DF id=0 sport=80 flags=SA seq=299 win=64240 rtt=1.5 ms
flood_driver mode=syn done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> syn` with the copy as `<lab-dir>`. It regenerates `out/syn.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
