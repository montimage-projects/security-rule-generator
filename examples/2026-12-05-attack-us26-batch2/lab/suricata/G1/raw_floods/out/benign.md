# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:26Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | lab captures of volumetric/raw-packet DoS flood wire behaviour for Suricata detection rules |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [T1499.001](https://attack.mitre.org/techniques/T1499/001/), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `raw_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:25Z |
| Frames | 104 (ether, pcap) |
| Duration | 8.601407 seconds (first packet 2026-12-05 20:54:03.138723 UTC) |
| Size | 17654 bytes |
| SHA-256 | `661729dd69e117110ac8c4265ed5a279770f6cc545cd9919552a6bde6eafe954` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::b86c:8fff:fe41:4481"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::7812:2aff:fe6b:9c3f"]
  end
  n0 -- "45 frames" --> n1
  n1 -- "33 frames" --> n0
  n3 -- "13 frames" --> n2
  n4 -- "13 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `22:d3:15:ea:e9:74` | `generator` (`g1suri-dosgen:test`) | 45 | 33 | Docker, while the lab ran |
| Server | `198.51.100.2` | `7e:eb:12:c7:89:76` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 33 | 45 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 26 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::b86c:8fff:fe41:4481` | `ba:6c:8f:41:44:81` | — | 13 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::7812:2aff:fe6b:9c3f` | `7a:12:2a:6b:9c:3f` | — | 13 | 0 | Docker, while the lab ran |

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

30 of 104 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;b86c#58;8fff#58;fe41#58;4481
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;7812#58;2aff#58;fe6b#58;9c3f
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.141 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.188 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [4] 0.319 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [5] 0.392 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.461 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.508 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.642 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.712 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.842 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [11] 0.962 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [12] 1.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [13] 1.162 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [14] 1.319 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [15] 1.381 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [16] 1.701 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 2.035 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [18] 2.146 s TCP 33752 → 80 [SYN]
  p0->>p1: [21] 2.146 s HTTP GET / HTTP/1.1
  p1-->>p0: [23] 2.146 s TCP HTTP/1.1 200 OK
  p1-->>p0: [25] 2.147 s HTTP HTTP/1.1 200 OK  (text/html)
  p4->>p3: [30] 2.355 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [31] 3.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p0->>p1: [32] 3.154 s TCP 33760 → 80 [SYN]
  p0->>p1: [35] 3.154 s HTTP GET / HTTP/1.1
  p1-->>p0: [37] 3.154 s TCP HTTP/1.1 200 OK
  p1-->>p0: [39] 3.154 s HTTP HTTP/1.1 200 OK  (text/html)
  p4->>p3: [44] 3.320 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [45] 3.574 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [46] 3.892 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  Note over p0,p1: 74 more frame(s) not drawn, 48 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5"]
  y-axis "frames"
  bar [6, 5, 4, 1, 14, 0, 14, 2, 13, 1, 12, 0, 12, 0, 14, 0, 4, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 60
  "MDNS" : 26
  "HTTP" : 12
  "ICMP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:104 bytes:15966
  ipv6                                   frames:26 bytes:5292
    udp                                  frames:26 bytes:5292
      mdns                               frames:26 bytes:5292
  ip                                     frames:78 bytes:10674
    tcp                                  frames:72 bytes:10422
      http                               frames:12 bytes:4938
        data-text-lines                  frames:6 bytes:4086
          tcp.segments                   frames:6 bytes:4086
    icmp                                 frames:6 bytes:252
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2              33 7272 bytes      45 3402 bytes      78 10 kB         2.146188000         6.4552
```

Packets (first 40 of 104) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.141437 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.4.4.1.4.e.f.f.f.f.8 …
    3   0.187788 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.319090 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    5   0.392082 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.4.4.1.4.e.f.f.f.f.8 …
    6   0.460558 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY f.3.c.9.b.6.e.f.f.f.a.2 …
    7   0.508001 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.642148 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.8.4.4.1.4.e.f.f.f.f.8 …
    9   0.712198 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY f.3.c.9.b.6.e.f.f.f.a.2 …
   10   0.842466 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::b86c:8fff:fe41:4481 PTR, cache flush dgx-spark.local SRV, cac …
   11   0.962011 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY f.3.c.9.b.6.e.f.f.f.a.2 …
   12   1.000395 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   13   1.162255 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::7812:2aff:fe6b:9c3f PTR, cache flush dgx-spark.local SRV, cac …
   14   1.318973 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   15   1.381205 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   16   1.701028 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   2.034865 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::b86c:8fff:fe41:4481 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.146188 198.51.100.3 → 198.51.100.2 TCP 74 33752 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844581170 TSecr=0 WS=1024
   19   2.146202 198.51.100.2 → 198.51.100.3 TCP 74 80 → 33752 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630531432 TSecr=3844581170 WS=1024
   20   2.146212 198.51.100.3 → 198.51.100.2 TCP 66 33752 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844581170 TSecr=3630531432
   21   2.146242 198.51.100.3 → 198.51.100.2 HTTP 142 GET / HTTP/1.1 
   22   2.146244 198.51.100.2 → 198.51.100.3 TCP 66 80 → 33752 [ACK] Seq=1 Ack=77 Win=65536 Len=0 TSval=3630531432 TSecr=3844581170
   23   2.146465 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   24   2.146520 198.51.100.3 → 198.51.100.2 TCP 66 33752 → 80 [ACK] Seq=77 Ack=239 Win=64512 Len=0 TSval=3844581170 TSecr=3630531432
   25   2.146553 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   26   2.146564 198.51.100.3 → 198.51.100.2 TCP 66 33752 → 80 [ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844581170 TSecr=3630531432
   27   2.146648 198.51.100.3 → 198.51.100.2 TCP 66 33752 → 80 [FIN, ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844581170 TSecr=3630531432
   28   2.146690 198.51.100.2 → 198.51.100.3 TCP 66 80 → 33752 [FIN, ACK] Seq=854 Ack=78 Win=65536 Len=0 TSval=3630531432 TSecr=3844581170
   29   2.146724 198.51.100.3 → 198.51.100.2 TCP 66 33752 → 80 [ACK] Seq=78 Ack=855 Win=64512 Len=0 TSval=3844581170 TSecr=3630531432
   30   2.354668 fe80::7812:2aff:fe6b:9c3f → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::7812:2aff:fe6b:9c3f PTR, cache flush dgx-spark.local SRV, cac …
   31   3.000655 fe80::b86c:8fff:fe41:4481 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   32   3.153716 198.51.100.3 → 198.51.100.2 TCP 74 33760 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844582177 TSecr=0 WS=1024
   33   3.153737 198.51.100.2 → 198.51.100.3 TCP 74 80 → 33760 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630532439 TSecr=3844582177 WS=1024
   34   3.153747 198.51.100.3 → 198.51.100.2 TCP 66 33760 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844582177 TSecr=3630532439
   35   3.153775 198.51.100.3 → 198.51.100.2 HTTP 142 GET / HTTP/1.1 
   36   3.153777 198.51.100.2 → 198.51.100.3 TCP 66 80 → 33760 [ACK] Seq=1 Ack=77 Win=65536 Len=0 TSval=3630532439 TSecr=3844582177
   37   3.153940 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   38   3.153963 198.51.100.3 → 198.51.100.2 TCP 66 33760 → 80 [ACK] Seq=77 Ack=239 Win=64512 Len=0 TSval=3844582178 TSecr=3630532440
   39   3.153979 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   40   3.153984 198.51.100.3 → 198.51.100.2 TCP 66 33760 → 80 [ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844582178 TSecr=3630532440
… 64 more
```

</details>

## Mechanism: Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 1, "claim": "the benign client sends a few ordinary HTTP GETs"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2", "max": 15, "claim": "benign stays well below the flood connection count"},
  {"filter": "icmp.type==8", "max": 10, "claim": "a few normal pings only"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 104 frames (1..20000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 6 frame(s), expected 1..∞ [claim: the benign client sends a few ordinary HTTP GETs]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2' matches 6 frame(s), expected 0..15 [claim: benign stays well below the flood connection count]
- PASS 'icmp.type==8' matches 3 frame(s), expected 0..10 [claim: a few normal pings only]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real hping3 timing and framing against a real nginx victim; a crafted trace cannot carry flood rate.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image (debian:bookworm-slim, hping3/nmap/slowhttptest/yersinia pinned, SHA256SUMS in image).
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator; msfsyn/land spoofed sources stay inside the /27 or are the victim itself.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/flood_driver.sh benign 198.51.100.2` |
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

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
flood_driver mode=benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`raw_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
