# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:51Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of hping3 DoS flood variants (direct UDP, Fraggle, Smurf, spoofed SYN, LAND, SYN-ACK reflection) against a single lab victim |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/) |
| Lab | `hping3-dos` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:50Z |
| Frames | 46 (ether, pcap) |
| Duration | 4.131255 seconds (first packet 2026-12-05 20:55:34.658065 UTC) |
| Size | 7451 bytes |
| SHA-256 | `9b0a87b160f47da7b8c680a27fc7bba29bd6cc60c2bd0ec9742e21fee7d51877` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::6816:d7ff:fe00:cba0"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::50aa:efff:feae:b30c"]
  end
  n3 -- "12 frames" --> n2
  n4 -- "12 frames" --> n2
  n0 -- "12 frames" --> n1
  n1 -- "10 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.3` | `ca:d5:4f:31:ad:53` | `generator` (built from `generator-image/`) | 12 | 10 | Docker, while the lab ran |
| Server | `203.0.113.2` | `1e:c1:8d:02:17:ac` | `victim` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 10 | 12 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 24 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::6816:d7ff:fe00:cba0` | `6a:16:d7:00:cb:a0` | — | 12 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::50aa:efff:feae:b30c` | `52:aa:ef:ae:b3:0c` | — | 12 | 0 | Docker, while the lab ran |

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

30 of 46 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.3
  participant p1 as Server<br/>203.0.113.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;6816#58;d7ff#58;fe00#58;cba0
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;50aa#58;efff#58;feae#58;b30c
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.068 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.084 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [4] 0.127 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [5] 0.195 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.212 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [7] 0.318 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.446 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.569 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.697 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.768 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.897 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.002 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [14] 1.128 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.202 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.329 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.886 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 2.013 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [19] 2.103 s TCP 42938 → 80 [SYN]
  p0->>p1: [22] 2.103 s HTTP GET / HTTP/1.1
  p1-->>p0: [24] 2.103 s HTTP HTTP/1.1 200 OK
  p0->>p1: [29] 2.103 s DNS Unknown operation (13) 0x6865[Malformed Packet]
  p1-->>p0: [30] 2.103 s DNS Standard query 0x0000
  p0->>p1: [31] 2.103 s DNS Unknown operation (13) 0x6865[Malformed Packet]
  p1-->>p0: [32] 2.104 s DNS Standard query 0x0000
  p0->>p1: [33] 2.104 s DNS Unknown operation (13) 0x6865[Malformed Packet]
  p1-->>p0: [34] 2.104 s DNS Standard query 0x0000
  p0->>p1: [35] 2.115 s ICMP Echo (ping) request  id=0x0700, seq=0/0, ttl=64
  p1-->>p0: [36] 2.115 s ICMP Echo (ping) reply    id=0x0700, seq=0/0, ttl=64 (re…
  p0->>p1: [37] 2.215 s ICMP Echo (ping) request  id=0x0700, seq=256/1, ttl=64
  Note over p0,p1: 16 more frame(s) not drawn, 7 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [5, 2, 2, 2, 1, 2, 2, 0, 0, 1, 19, 4, 0, 0, 0, 2, 1, 1, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "MDNS" : 24
  "TCP" : 8
  "DNS" : 6
  "ICMP" : 6
  "HTTP" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:46 bytes:6691
  ipv6                                   frames:24 bytes:4936
    udp                                  frames:24 bytes:4936
      mdns                               frames:24 bytes:4936
  ip                                     frames:22 bytes:1755
    tcp                                  frames:10 bytes:810
      http                               frames:2 bytes:266
    udp                                  frames:6 bytes:357
      dns                                frames:6 bytes:357
        _ws.malformed                    frames:3 bytes:171
    icmp                                 frames:6 bytes:588
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.3          <-> 203.0.113.2               10 811 bytes      12 944 bytes      22 1755 bytes     2.102793000         0.2121
```

Packets (first 40 of 46) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.067901 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.b.c.0.0.e.f.f.f.7.d …
    3   0.084283 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.127122 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    5   0.194590 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.0.3.b.e.a.e.f.f.f.f.e …
    6   0.211907 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    7   0.318262 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.b.c.0.0.e.f.f.f.7.d …
    8   0.445745 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.0.3.b.e.a.e.f.f.f.f.e …
    9   0.568702 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 0.a.b.c.0.0.e.f.f.f.7.d …
   10   0.696837 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY c.0.3.b.e.a.e.f.f.f.f.e …
   11   0.768405 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::6816:d7ff:fe00:cba0 PTR, cache flush dgx-spark.local SRV, cac …
   12   0.896501 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::50aa:efff:feae:b30c PTR, cache flush dgx-spark.local SRV, cac …
   13   1.001636 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   14   1.127557 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.201792 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   16   1.328854 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.885824 fe80::6816:d7ff:fe00:cba0 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::6816:d7ff:fe00:cba0 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.013401 fe80::50aa:efff:feae:b30c → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::50aa:efff:feae:b30c PTR, cache flush dgx-spark.local SRV, cac …
   19   2.102793  203.0.113.3 → 203.0.113.2  TCP 74 42938 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2594690553 TSecr=0 WS=1024
   20   2.102813  203.0.113.2 → 203.0.113.3  TCP 74 80 → 42938 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2723874273 TSecr=2594690553 WS=1024
   21   2.102829  203.0.113.3 → 203.0.113.2  TCP 66 42938 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2594690553 TSecr=2723874273
   22   2.103120  203.0.113.3 → 203.0.113.2  HTTP 141 GET / HTTP/1.1 
   23   2.103132  203.0.113.2 → 203.0.113.3  TCP 66 80 → 42938 [ACK] Seq=1 Ack=76 Win=65536 Len=0 TSval=2723874273 TSecr=2594690553
   24   2.103337  203.0.113.2 → 203.0.113.3  HTTP 125 HTTP/1.1 200 OK 
   25   2.103359  203.0.113.3 → 203.0.113.2  TCP 66 42938 → 80 [ACK] Seq=76 Ack=60 Win=64512 Len=0 TSval=2594690553 TSecr=2723874273
   26   2.103371  203.0.113.3 → 203.0.113.2  TCP 66 42938 → 80 [FIN, ACK] Seq=76 Ack=60 Win=64512 Len=0 TSval=2594690553 TSecr=2723874273
   27   2.103376  203.0.113.2 → 203.0.113.3  TCP 66 80 → 42938 [FIN, ACK] Seq=60 Ack=77 Win=65536 Len=0 TSval=2723874273 TSecr=2594690553
   28   2.103388  203.0.113.3 → 203.0.113.2  TCP 66 42938 → 80 [ACK] Seq=77 Ack=61 Win=64512 Len=0 TSval=2594690553 TSecr=2723874273
   29   2.103409  203.0.113.3 → 203.0.113.2  DNS 57 Unknown operation (13) 0x6865[Malformed Packet]
   30   2.103446  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   31   2.103478  203.0.113.3 → 203.0.113.2  DNS 57 Unknown operation (13) 0x6865[Malformed Packet]
   32   2.103505  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   33   2.103516  203.0.113.3 → 203.0.113.2  DNS 57 Unknown operation (13) 0x6865[Malformed Packet]
   34   2.103524  203.0.113.2 → 203.0.113.3  DNS 62 Standard query 0x0000
   35   2.114679  203.0.113.3 → 203.0.113.2  ICMP 98 Echo (ping) request  id=0x0700, seq=0/0, ttl=64
   36   2.114701  203.0.113.2 → 203.0.113.3  ICMP 98 Echo (ping) reply    id=0x0700, seq=0/0, ttl=64 (request in 35)
   37   2.214784  203.0.113.3 → 203.0.113.2  ICMP 98 Echo (ping) request  id=0x0700, seq=256/1, ttl=64
   38   2.214810  203.0.113.2 → 203.0.113.3  ICMP 98 Echo (ping) reply    id=0x0700, seq=256/1, ttl=64 (request in 37)
   39   2.314873  203.0.113.3 → 203.0.113.2  ICMP 98 Echo (ping) request  id=0x0700, seq=512/2, ttl=64
   40   2.314895  203.0.113.2 → 203.0.113.3  ICMP 98 Echo (ping) reply    id=0x0700, seq=512/2, ttl=64 (request in 39)
… 6 more
```

</details>

## Mechanism: hping3 DoS flood lab — mechanism

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "http.request && ip.dst==203.0.113.2", "min": 1, "claim": "a normal HTTP GET to the victim"},
  {"filter": "udp.dstport==53 && ip.dst==203.0.113.2", "min": 1, "claim": "a normal DNS-style UDP query"},
  {"filter": "icmp.type==8", "min": 1, "claim": "a few ordinary pings"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0", "max": 50, "claim": "benign stays far below the SYN flood count"},
  {"filter": "udp.length==8", "max": 5, "claim": "benign UDP carries payload (not the empty-payload flood)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 46 frames (1..40000)
- PASS 'http.request && ip.dst==203.0.113.2' matches 1 frame(s), expected 1..∞ [claim: a normal HTTP GET to the victim]
- PASS 'udp.dstport==53 && ip.dst==203.0.113.2' matches 3 frame(s), expected 1..∞ [claim: a normal DNS-style UDP query]
- PASS 'icmp.type==8' matches 3 frame(s), expected 1..∞ [claim: a few ordinary pings]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0' matches 1 frame(s), expected 0..50 [claim: benign stays far below the SYN flood count]
- PASS 'udp.length==8' matches 0 frame(s), expected 0..5 [claim: benign UDP carries payload (not the empty-payload flood)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real hping3 for the packet shapes, timing and flags
- **Server/client:** victim python:3.12-slim (stdlib responder on TCP/80, UDP/19 chargen, UDP/53); generator Debian 11 with distro hping3
- **Stand-ins:** 203.0.113.2 = lab victim, 203.0.113.3 = attacker; spoofed sources are lab/TEST-NET or (SYN flood) random
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python3 /lab/hping3_driver.py benign` |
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

Generator output (last 9 lines of [`benign.generator.log`](benign.generator.log)):

```text
+ hping3 --icmp -c 3 -i u100000 -d 56 203.0.113.2

--- 203.0.113.2 hping statistic ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 0.8/1.4/1.7 ms
HPING 203.0.113.2 (eth0 203.0.113.2): icmp mode set, 28 headers + 56 data bytes
len=84 ip=203.0.113.2 ttl=64 id=51980 icmp_seq=0 rtt=0.8 ms
len=84 ip=203.0.113.2 ttl=64 id=52043 icmp_seq=1 rtt=1.7 ms
len=84 ip=203.0.113.2 ttl=64 id=52118 icmp_seq=2 rtt=1.7 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`hping3-dos`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
