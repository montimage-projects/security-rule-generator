# benign_burst.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:26:21Z; regenerate with: cyberlab doc <lab> benign_burst.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:26:20Z |
| Frames | 3856 (ether, pcap) |
| Duration | 3.878595 seconds (first packet 2026-12-05 21:26:04.028927 UTC) |
| Size | 361458 bytes |
| SHA-256 | `47c40eddaafcbeb71928cd60839c12a3e370011422606d66041aa66d276ece78` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::98d3:fcff:fe49:2990"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::1c97:eff:fece:361c"]
  end
  n0 -- "2038 frames" --> n1
  n1 -- "1794 frames" --> n0
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `ae:4a:8f:d8:fa:ea` | `generator` (built from `generator-image/`) | 2038 | 1794 | Docker, while the lab ran |
| Server | `203.0.113.2` | `a6:09:45:35:ab:b7` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 1794 | 2038 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::98d3:fcff:fe49:2990` | `9a:d3:fc:49:29:90` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::1c97:eff:fece:361c` | `1e:97:0e:ce:36:1c` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 3856 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;98d3#58;fcff#58;fe49#58;2990
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;1c97#58;eff#58;fece#58;361c
  p2->>p3: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [2] 0.006 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [3] 0.009 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.064 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [5] 0.069 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.072 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [7] 0.259 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.322 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.510 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.572 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.710 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.772 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.006 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [14] 1.053 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.070 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.116 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.763 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.825 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 2.412 s TCP 35204 → 80 [SYN]
  p0->>p1: [22] 2.412 s HTTP GET /?0 HTTP/1.1
  p1-->>p0: [24] 2.412 s HTTP HTTP/1.1 200 OK
  p0->>p1: [29] 2.412 s TCP 35212 → 80 [SYN]
  p0->>p1: [32] 2.412 s HTTP GET /?1 HTTP/1.1
  p1-->>p0: [34] 2.412 s HTTP HTTP/1.1 200 OK
  p0->>p1: [39] 2.412 s TCP 35220 → 80 [SYN]
  p0->>p1: [42] 2.412 s HTTP GET /?2 HTTP/1.1
  p1-->>p0: [44] 2.412 s HTTP HTTP/1.1 200 OK
  p0->>p1: [50] 2.413 s TCP 35226 → 80 [SYN]
  p0->>p1: [53] 2.413 s HTTP GET /?3 HTTP/1.1
  p1-->>p0: [55] 2.413 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 3826 more frame(s) not drawn, 2332 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8"]
  y-axis "frames"
  bar [6, 2, 2, 2, 0, 4, 0, 0, 1, 1, 0, 0, 3832, 0, 0, 4, 0, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3232
  "HTTP" : 600
  "MDNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:3856 bytes:299738
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:3832 bytes:294802
    tcp                                  frames:3832 bytes:294802
      http                               frames:600 bytes:77890
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2             1794 134 kB       2038 159 kB       3832 294 kB        2.411701000         0.0529
```

Packets (first 40 of 3856) (`tshark -n -r benign_burst.pcap`):

```text
    1   0.000000 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.005924 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    3   0.009135 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.9.9.2.9.4.e.f.f.f.c.f …
    4   0.063520 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    5   0.068677 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.071818 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.1.6.3.e.c.e.f.f.f.e.0. …
    7   0.259390 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.9.9.2.9.4.e.f.f.f.c.f …
    8   0.321982 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.1.6.3.e.c.e.f.f.f.e.0. …
    9   0.509895 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.9.9.2.9.4.e.f.f.f.c.f …
   10   0.571977 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.1.6.3.e.c.e.f.f.f.e.0. …
   11   0.709929 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::98d3:fcff:fe49:2990 PTR, cache flush dgx-spark.local SRV, cac …
   12   0.771946 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::1c97:eff:fece:361c PTR, cache flush dgx-spark.local SRV, cache …
   13   1.006078 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   14   1.052698 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.069590 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.116487 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.763294 fe80::98d3:fcff:fe49:2990 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::98d3:fcff:fe49:2990 PTR, cache flush dgx-spark.local SRV, cac …
   18   1.825105 fe80::1c97:eff:fece:361c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::1c97:eff:fece:361c PTR, cache flush dgx-spark.local SRV, cache …
   19   2.411701  203.0.113.3 → 203.0.113.2  TCP 74 35204 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2596520233 TSecr=0 WS=1024
   20   2.411718  203.0.113.2 → 203.0.113.3  TCP 74 80 → 35204 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2725703953 TSecr=2596520233 WS=1024
   21   2.411728  203.0.113.3 → 203.0.113.2  TCP 66 35204 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   22   2.411759  203.0.113.3 → 203.0.113.2  HTTP 133 GET /?0 HTTP/1.1 
   23   2.411762  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35204 [ACK] Seq=1 Ack=68 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   24   2.411843  203.0.113.2 → 203.0.113.3  HTTP 125 HTTP/1.1 200 OK 
   25   2.411861  203.0.113.3 → 203.0.113.2  TCP 66 35204 → 80 [ACK] Seq=68 Ack=60 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   26   2.411872  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35204 [FIN, ACK] Seq=60 Ack=68 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   27   2.411936  203.0.113.3 → 203.0.113.2  TCP 66 35204 → 80 [FIN, ACK] Seq=68 Ack=61 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   28   2.411963  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35204 [ACK] Seq=61 Ack=69 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   29   2.412109  203.0.113.3 → 203.0.113.2  TCP 74 35212 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2596520233 TSecr=0 WS=1024
   30   2.412132  203.0.113.2 → 203.0.113.3  TCP 74 80 → 35212 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2725703953 TSecr=2596520233 WS=1024
   31   2.412150  203.0.113.3 → 203.0.113.2  TCP 66 35212 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   32   2.412193  203.0.113.3 → 203.0.113.2  HTTP 133 GET /?1 HTTP/1.1 
   33   2.412199  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35212 [ACK] Seq=1 Ack=68 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   34   2.412271  203.0.113.2 → 203.0.113.3  HTTP 125 HTTP/1.1 200 OK 
   35   2.412290  203.0.113.3 → 203.0.113.2  TCP 66 35212 → 80 [ACK] Seq=68 Ack=60 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   36   2.412303  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35212 [FIN, ACK] Seq=60 Ack=68 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   37   2.412314  203.0.113.3 → 203.0.113.2  TCP 66 35212 → 80 [FIN, ACK] Seq=68 Ack=61 Win=64512 Len=0 TSval=2596520233 TSecr=2725703953
   38   2.412321  203.0.113.2 → 203.0.113.3  TCP 66 80 → 35212 [ACK] Seq=61 Ack=69 Win=65536 Len=0 TSval=2725703953 TSecr=2596520233
   39   2.412398  203.0.113.3 → 203.0.113.2  TCP 74 35220 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2596520233 TSecr=0 WS=1024
   40   2.412410  203.0.113.2 → 203.0.113.3  TCP 74 80 → 35220 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2725703953 TSecr=2596520233 WS=1024
… 3816 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## benign_burst.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "http.request && ip.dst==203.0.113.2", "min": 100, "claim": "a burst of ordinary HTTP GETs"},
  {"filter": "tcp.flags.reset==1 && tcp.flags.ack==1", "min": 100, "claim": "closed-port connects produce RST+ACK (not bare RST)"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size_value==512", "max": 0, "claim": "no window-512 SYNs in benign"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 3856 frames (1..40000)
- PASS 'http.request && ip.dst==203.0.113.2' matches 300 frame(s), expected 100..∞ [claim: a burst of ordinary HTTP GETs]
- PASS 'tcp.flags.reset==1 && tcp.flags.ack==1' matches 300 frame(s), expected 100..∞ [claim: closed-port connects produce RST+ACK (not bare RST)]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.window_size_value==512' matches 0 frame(s), expected 0..0 [claim: no window-512 SYNs in benign]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign_burst"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign_burst.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign_burst.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> benign_burst`
- **Environment:** `MODE=benign_burst`, `PCAP=benign_burst`, `CYBERLAB_TIMEOUT=150`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign_burst.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py benign_burst` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `1b81b218d0a30d81…` | same |
| [`hping3_driver.py`](../hping3_driver.py) | `a18b955a1cb8dcad…` | same |
| [`loic_udp.py`](../loic_udp.py) | `391d6339fe8123cd…` | same |
| [`msf_synflood.py`](../msf_synflood.py) | `d06a0f76790951c5…` | same |
| [`victim_responder.py`](../victim_responder.py) | `f8acfb75a8ec2c17…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `5e50f85ab694019e…` | same |
| [`generator-image/src/dnsdrdos.c`](../generator-image/src/dnsdrdos.c) | `7be16c76bc50e0af…` | same |
| [`generator-image/src/goldeneye.py`](../generator-image/src/goldeneye.py) | `97eafe32fb3b1547…` | same |
| [`generator-image/src/hulk.py`](../generator-image/src/hulk.py) | `9c99990392dc5553…` | same |
| [`generator-image/src/pig.py`](../generator-image/src/pig.py) | `0693abc917da8204…` | same |
| [`generator-image/src/pig.py.commit`](../generator-image/src/pig.py.commit) | `b2c2bf980d23cf72…` | same |
| [`generator-image/src/slowloris.pl`](../generator-image/src/slowloris.pl) | `f60a075091144a9d…` | same |
| [`generator-image/src/slowloris.py`](../generator-image/src/slowloris.py) | `89707478b54e35b7…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign_burst` with the copy as `<lab-dir>`. It regenerates `out/benign_burst.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
