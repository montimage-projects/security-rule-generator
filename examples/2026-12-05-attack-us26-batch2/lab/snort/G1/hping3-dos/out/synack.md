# synack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:30Z; regenerate with: cyberlab doc <lab> synack.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:29Z |
| Frames | 4023 (ether, pcap) |
| Duration | 4.392555 seconds (first packet 2026-12-05 20:55:12.896825 UTC) |
| Size | 285210 bytes |
| SHA-256 | `4fb33522b537b5722a101f66fc7e98215eeae8363deeb97f5296d25ee889739c` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::5891:b7ff:fe2b:a969"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::8838:6aff:fe76:447"]
  end
  n0 -- "2000 frames" --> n1
  n1 -- "2000 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "11 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `9e:fc:e4:ea:d5:8f` | `generator` (built from `generator-image/`) | 2000 | 2000 | Docker, while the lab ran |
| Server | `203.0.113.2` | `c2:ae:a4:86:37:36` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 2000 | 2000 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 23 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::5891:b7ff:fe2b:a969` | `5a:91:b7:2b:a9:69` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::8838:6aff:fe76:447` | `8a:38:6a:76:04:47` | — | 11 | 0 | Docker, while the lab ran |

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

30 of 4023 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;5891#58;b7ff#58;fe2b#58;a969
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;8838#58;6aff#58;fe76#58;447
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.196 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.264 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.446 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.640 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [6] 0.697 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.835 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [8] 0.897 s MDNS Standard query response 0x0000 TXT, cache flush AAAA…
  p4->>p3: [9] 0.903 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [10] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [11] 1.086 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [12] 1.336 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [13] 1.508 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [14] 1.537 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [15] 1.641 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [16] 2.142 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [17] 2.148 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p1-->>p0: [19] 2.288 s TCP 80 → 2399 [RST]
  p1-->>p0: [21] 2.288 s TCP 80 → 2400 [RST]
  p1-->>p0: [23] 2.288 s TCP 80 → 2401 [RST]
  p1-->>p0: [25] 2.289 s TCP 80 → 2402 [RST]
  p1-->>p0: [27] 2.289 s TCP 80 → 2403 [RST]
  p1-->>p0: [29] 2.289 s TCP 80 → 2404 [RST]
  p1-->>p0: [31] 2.289 s TCP 80 → 2405 [RST]
  p1-->>p0: [33] 2.289 s TCP 80 → 2406 [RST]
  p1-->>p0: [35] 2.289 s TCP 80 → 2407 [RST]
  p1-->>p0: [37] 2.290 s TCP 80 → 2408 [RST]
  p1-->>p0: [39] 2.290 s TCP 80 → 2409 [RST]
  p1-->>p0: [41] 2.290 s TCP 80 → 2410 [RST]
  p1-->>p0: [43] 2.290 s TCP 80 → 2411 [RST]
  Note over p0,p1: 3993 more frame(s) not drawn, 2000 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2"]
  y-axis "frames"
  bar [2, 1, 1, 2, 3, 2, 1, 2, 1, 0, 2, 1234, 2082, 685, 0, 1, 0, 0, 2, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 4000
  "MDNS" : 23
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4023 bytes:220818
  ipv6                                   frames:23 bytes:4818
    udp                                  frames:23 bytes:4818
      mdns                               frames:23 bytes:4818
  ip                                     frames:4000 bytes:216000
    tcp                                  frames:4000 bytes:216000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2             2000 108 kB       2000 108 kB       4000 216 kB        2.287943000         0.3750
```

Packets (first 40 of 4023) (`tshark -n -r synack.pcap`):

```text
    1   0.000000 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.195521 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.6.9.a.b.2.e.f.f.f.7.b …
    3   0.263549 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.446209 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.6.9.a.b.2.e.f.f.f.7.b …
    5   0.640195 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.696654 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 9.6.9.a.b.2.e.f.f.f.7.b …
    7   0.835228 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.4.4.0.6.7.e.f.f.f.a.6. …
    8   0.897234 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5891:b7ff:fe2b:a969 PTR, cache flush dgx-spark.local SRV, cac …
    9   0.902534 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   10   1.000879 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   11   1.085647 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.4.4.0.6.7.e.f.f.f.a.6. …
   12   1.335939 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 7.4.4.0.6.7.e.f.f.f.a.6. …
   13   1.508002 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   14   1.536778 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::8838:6aff:fe76:447 PTR, cache flush dgx-spark.local SRV, cache …
   15   1.641044 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   2.142061 fe80::5891:b7ff:fe2b:a969 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5891:b7ff:fe2b:a969 PTR, cache flush dgx-spark.local SRV, cac …
   17   2.148230 fe80::8838:6aff:fe76:447 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spar …
   18   2.287943  203.0.113.3 → 203.0.113.2  TCP 54 2399 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   19   2.287965  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2399 [RST] Seq=1 Win=0 Len=0
   20   2.288180  203.0.113.3 → 203.0.113.2  TCP 54 2400 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   21   2.288198  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2400 [RST] Seq=1 Win=0 Len=0
   22   2.288397  203.0.113.3 → 203.0.113.2  TCP 54 2401 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   23   2.288411  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2401 [RST] Seq=1 Win=0 Len=0
   24   2.288592  203.0.113.3 → 203.0.113.2  TCP 54 2402 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   25   2.288601  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2402 [RST] Seq=1 Win=0 Len=0
   26   2.288773  203.0.113.3 → 203.0.113.2  TCP 54 2403 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   27   2.288781  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2403 [RST] Seq=1 Win=0 Len=0
   28   2.288950  203.0.113.3 → 203.0.113.2  TCP 54 2404 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   29   2.288956  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2404 [RST] Seq=1 Win=0 Len=0
   30   2.289119  203.0.113.3 → 203.0.113.2  TCP 54 2405 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   31   2.289125  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2405 [RST] Seq=1 Win=0 Len=0
   32   2.289298  203.0.113.3 → 203.0.113.2  TCP 54 2406 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   33   2.289305  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2406 [RST] Seq=1 Win=0 Len=0
   34   2.289475  203.0.113.3 → 203.0.113.2  TCP 54 2407 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   35   2.289482  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2407 [RST] Seq=1 Win=0 Len=0
   36   2.289655  203.0.113.3 → 203.0.113.2  TCP 54 2408 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   37   2.289663  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2408 [RST] Seq=1 Win=0 Len=0
   38   2.289842  203.0.113.3 → 203.0.113.2  TCP 54 2409 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
   39   2.289851  203.0.113.2 → 203.0.113.3  TCP 54 80 → 2409 [RST] Seq=1 Win=0 Len=0
   40   2.290013  203.0.113.3 → 203.0.113.2  TCP 54 2410 → 80 [SYN, ACK] Seq=0 Ack=1 Win=512 Len=0
… 3983 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## synack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.dst==203.0.113.2", "min": 1500, "claim": "SYN-ACK reflection: >=1500 unsolicited SYN-ACK segments reaching the victim"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4023 frames (1..40000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.dst==203.0.113.2' matches 2000 frame(s), expected 1500..∞ [claim: SYN-ACK reflection: >=1500 unsolicited SYN-ACK segments reaching the victim]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode synack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/synack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 3 checks, PASS"]
  s6["out/synack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> synack`
- **Environment:** `MODE=synack`, `PCAP=synack`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/synack.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py synack` |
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

Generator output (last 15 lines of [`synack.generator.log`](synack.generator.log)):

```text
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1985 win=0 rtt=0.4 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1986 win=0 rtt=0.2 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1987 win=0 rtt=2.0 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1988 win=0 rtt=1.8 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1989 win=0 rtt=1.7 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1990 win=0 rtt=1.4 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1991 win=0 rtt=1.2 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1992 win=0 rtt=1.0 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1993 win=0 rtt=0.8 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1994 win=0 rtt=0.6 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1995 win=0 rtt=0.4 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1996 win=0 rtt=0.3 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1997 win=0 rtt=0.1 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1998 win=0 rtt=1.9 ms
len=40 ip=203.0.113.2 ttl=64 DF id=0 sport=80 flags=R seq=1999 win=0 rtt=1.8 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> synack` with the copy as `<lab-dir>`. It regenerates `out/synack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
