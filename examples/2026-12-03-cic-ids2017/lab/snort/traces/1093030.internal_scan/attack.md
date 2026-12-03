# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:42Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap SYN scan of 1-1024 (window-1024 SYNs, RST/ACK seq 0 from closed ports), nmap OS detection (T1-T7 and ECN probes), nmap -sV -sC on 80/8080 (NSE User-Agent).

| | |
|---|---|
| Mission | Produce internal port-scan traces from a compromised LAN host (nmap SYN scan, OS detection, version scan with default scripts; Metasploit TCP portscan) and a benign trace of normal client traffic to the same host |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `1093030.internal_scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:19:23Z |
| Frames | 4907 (ether, pcap) |
| Duration | 9.423061 seconds (first packet 2026-12-03 09:18:56.560866 UTC) |
| Size | 407679 bytes |
| SHA-256 | `b63d9331becd113a1118aa375a51f2f53a563a3f1660af9bd6c74293531836b4` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "2464 frames" --> n1
  n1 -- "2443 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `e2:23:d6:6d:2e:a8` | `generator` (built from `generator-image/`) | 2464 | 2443 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `36:cb:18:f0:f1:34` | `victim` (built from `victim-image/`) | 2443 | 2464 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (attack.mitre.org/techniques/T1046/, fetched 2026-12-03) |
| ATT&CK technique | [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery (fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (mapped from T1046 by fetch_intel.py --capec, fetched 2026-12-03) |
| Other | — | no CVE (scanning exploits no vulnerability) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap sources fetched 2026-12-03 (scan_engine_raw.cc/tcpip.cc raw SYN window 1024; osscan2.cc probe flags/windows: T3 SYN+FIN+URG+PSH window 256, ECN probe SYN+ECE+CWR window 3; nselib/http.lua NSE User-Agent) and the nmap reference guide -> the real nmap 7.9x from Alpine and the real Metasploit 6.5.13 portscan module, T4 timing, ports 1-1024

## What it contains

- **Protocol:** TCP (and HTTP for NSE)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093030-1093035
- **Mission scope:** TCP port scanning between hosts of one LAN, for Snort 3 rules sids 1093030-1093035 (issue #90, CIC-IDS2017 "Infiltration": after compromise the Vista host runs a portscan and nmap scans against all internal clients)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Infiltration (internal scan stage) -> attack.pcap, attack-connect.pcap, benign.pcap

### Exchange

30 of 4907 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 39347 → 995 [SYN]
  p1-->>p0: [2] 0.000 s TCP 995 → 39347 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 39347 → 143 [SYN]
  p1-->>p0: [4] 0.000 s TCP 143 → 39347 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 39347 → 111 [SYN]
  p1-->>p0: [6] 0.000 s TCP 111 → 39347 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 39347 → 443 [SYN]
  p1-->>p0: [8] 0.000 s TCP 443 → 39347 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 39347 → 256 [SYN]
  p1-->>p0: [10] 0.000 s TCP 256 → 39347 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 39347 → 554 [SYN]
  p1-->>p0: [12] 0.000 s TCP 554 → 39347 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 39347 → 993 [SYN]
  p1-->>p0: [14] 0.000 s TCP 993 → 39347 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 39347 → 587 [SYN]
  p1-->>p0: [16] 0.000 s TCP 587 → 39347 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 39347 → 139 [SYN]
  p1-->>p0: [18] 0.000 s TCP 139 → 39347 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 39347 → 23 [SYN]
  p1-->>p0: [20] 0.000 s TCP 23 → 39347 [RST, ACK]
  p0->>p1: [21] 0.000 s TCP 39347 → 21 [SYN]
  p1-->>p0: [22] 0.000 s TCP 21 → 39347 [RST, ACK]
  p0->>p1: [23] 0.000 s TCP 39347 → 80 [SYN]
  p0->>p1: [25] 0.000 s TCP 39347 → 80 [RST]
  p0->>p1: [26] 0.000 s TCP 39347 → 110 [SYN]
  p1-->>p0: [27] 0.000 s TCP 110 → 39347 [RST, ACK]
  p0->>p1: [28] 0.000 s TCP 39347 → 22 [SYN]
  p1-->>p0: [29] 0.000 s TCP 22 → 39347 [RST, ACK]
  p0->>p1: [30] 0.000 s TCP 39347 → 445 [SYN]
  p1-->>p0: [31] 0.000 s TCP 445 → 39347 [RST, ACK]
  Note over p0,p1: 4877 more frame(s) not drawn, 554 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9"]
  y-axis "frames"
  bar [2049, 2002, 15, 25, 2, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 802]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 4767
  "HTTP" : 134
  "ICMP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4907 bytes:329143
  ip                                     frames:4907 bytes:329143
    tcp                                  frames:4901 bytes:327994
      http                               frames:134 bytes:39805
        data-text-lines                  frames:65 bytes:23590
          tcp.segments                   frames:65 bytes:23590
        urlencoded-form                  frames:2 bytes:741
    icmp                                 frames:6 bytes:1149
      data                               frames:2 bytes:441
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              2443 170 kB       2464 158 kB       4907 329 kB        0.000000000         9.4231
```

Packets (first 40 of 4907) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 995 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 54 995 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000032   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000035   172.22.0.1 → 172.22.0.2   TCP 54 143 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000043   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000046   172.22.0.1 → 172.22.0.2   TCP 54 111 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000053   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    8   0.000055   172.22.0.1 → 172.22.0.2   TCP 54 443 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000062   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 256 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   10   0.000064   172.22.0.1 → 172.22.0.2   TCP 54 256 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000071   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 554 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   12   0.000073   172.22.0.1 → 172.22.0.2   TCP 54 554 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000080   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   14   0.000083   172.22.0.1 → 172.22.0.2   TCP 54 993 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000089   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   16   0.000092   172.22.0.1 → 172.22.0.2   TCP 54 587 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000098   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 139 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   18   0.000102   172.22.0.1 → 172.22.0.2   TCP 54 139 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000109   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   20   0.000112   172.22.0.1 → 172.22.0.2   TCP 54 23 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000152   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   22   0.000155   172.22.0.1 → 172.22.0.2   TCP 54 21 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000162   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   24   0.000170   172.22.0.1 → 172.22.0.2   TCP 58 80 → 39347 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   25   0.000177   172.22.0.2 → 172.22.0.1   TCP 54 39347 → 80 [RST] Seq=1 Win=0 Len=0
   26   0.000184   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   27   0.000187   172.22.0.1 → 172.22.0.2   TCP 54 110 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   28   0.000196   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   29   0.000199   172.22.0.1 → 172.22.0.2   TCP 54 22 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   30   0.000205   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   31   0.000208   172.22.0.1 → 172.22.0.2   TCP 54 445 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   32   0.000214   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   33   0.000218   172.22.0.1 → 172.22.0.2   TCP 54 199 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000224   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   35   0.000226   172.22.0.1 → 172.22.0.2   TCP 54 53 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000232   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000235   172.22.0.1 → 172.22.0.2   TCP 54 25 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000241   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000244   172.22.0.1 → 172.22.0.2   TCP 54 113 → 39347 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000250   172.22.0.2 → 172.22.0.1   TCP 58 39347 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 4867 more
```

</details>

## Mechanism: Internal port scan from a compromised host

**Who is who:** the attacker is the lab `generator` service, playing the compromised LAN host that runs nmap and the Metasploit portscan module; the victim is the `victim` service, another LAN host with web servers on 80 and 8080 and every other port closed. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Compromised host (nmap / Metasploit)
  participant V as LAN host
  loop every port 1-1024
    A->>V: SYN
    V-->>A: RST/ACK seq 0 (closed) or SYN/ACK (open)
  end
  A->>V: OS-detection probes (T1-T7, ECN)
  A->>V: HTTP requests with the NSE User-Agent
```

After the compromise the attacker maps the internal network from the victim host. nmap's SYN scan sends raw SYNs with window 1024 and only an MSS option; closed ports answer RST/ACK with sequence 0 (RFC 9293 3.10.7.1). OS detection adds probes with flag sets and windows no TCP stack sends (T3: SYN+FIN+URG+PSH, window 256; ECN: SYN+ECE+CWR, window 3). Version detection with default scripts sends HTTP requests with the NSE User-Agent. Metasploit's TCP portscan uses full kernel connects, so only the SYN rate gives it away. A detector counts SYNs and resets per host and matches the fixed probe shapes.

### In this trace

```mermaid
sequenceDiagram
  participant A as nmap
  participant V as LAN host
  A->>V: -sS 1-1024 (window 1024)
  A->>V: -O probes (T3 SFPU w256, ECN SEC w3, ...)
  A->>V: -sV -sC 80,8080 (NSE User-Agent)
```

### References

- [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) - SYN and connect scans
- [nmap OS detection methods](https://nmap.org/book/osdetect-methods.html) - T1-T7 and ECN probes
- [nmap osscan2.cc](https://github.com/nmap/nmap/blob/master/osscan2.cc) - probe flags and windows
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua) - NSE User-Agent
- [RFC 9293 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) - closed port answers RST with seq 0
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/) - Network Service Discovery
- [MITRE ATT&CK T1018](https://attack.mitre.org/techniques/T1018/) - Remote System Discovery
- [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) - Port Scanning

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "min": 1000, "claim": "nmap raw SYN probes with window 1024"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "window": 2, "min": 21, "claim": ">20 in 2 s (rule 1093030 threshold)"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "window": 3, "min": 31, "claim": ">30 closed-port resets in 3 s (rule 1093031 threshold)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "window": 5, "min": 101, "claim": ">100 SYN in 5 s (rule 1093032 threshold)"},
  {"filter": "tcp.flags == 0x02b && tcp.window_size_value == 256", "min": 1, "claim": "nmap OS probe T3: SYN+FIN+URG+PSH, window 256 (osscan2.cc)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ece == 1 && tcp.flags.cwr == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 3 && tcp.urgent_pointer == 63477", "min": 1, "claim": "nmap OS ECN probe: SYN+ECE+CWR (plus a reserved bit), window 3, urgent pointer 0xF7F5 (osscan2.cc)"},
  {"filter": "http.user_agent contains \"Nmap Scripting Engine\"", "min": 1, "claim": "NSE http scripts"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4907 frames (1..30000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 2026 frame(s), expected 1000..∞ [claim: nmap raw SYN probes with window 1024]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 2026 frame(s), at most 2024 in any 2 s window, expected 21..∞ in 2 s [claim: >20 in 2 s (rule 1093030 threshold)]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 2023 frame(s), at most 2023 in any 3 s window, expected 31..∞ in 3 s [claim: >30 closed-port resets in 3 s (rule 1093031 threshold)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 2106 frame(s), at most 2040 in any 5 s window, expected 101..∞ in 5 s [claim: >100 SYN in 5 s (rule 1093032 threshold)]
- PASS 'tcp.flags == 0x02b && tcp.window_size_value == 256' matches 4 frame(s), expected 1..∞ [claim: nmap OS probe T3: SYN+FIN+URG+PSH, window 256 (osscan2.cc)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ece == 1 && tcp.flags.cwr == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 3 && tcp.urgent_pointer == 63477' matches 1 frame(s), expected 1..∞ [claim: nmap OS ECN probe: SYN+ECE+CWR (plus a reserved bit), window 3, urgent pointer 0xF7F5 (osscan2.cc)]
- PASS 'http.user_agent contains "Nmap Scripting Engine"' matches 55 frame(s), expected 1..∞ [claim: NSE http scripts]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - rates, windows and probe flags come from the real tools
- **Server/client:** victim built from python:3.12-slim sha256:5e2bdb1b0d54 (http.server on 80 and 8080); generator built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 + Alpine nmap, nmap-scripts
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-generator:latest` | `sha256:5170f9d52749` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-victim:latest` | `sha256:b35f9a437fad` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| base `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | `sha256:c8fdedcdbfa6` | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3042fbc56b6ce3e8…` | same |
| [`gen/gen.sh`](../gen/gen.sh) | `4e653e66f632679c…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `b2feef8cf47f4714…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `b0d49d1570c8f646…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
Nmap scan report for victim (172.22.0.1)
Host is up (0.000040s latency).

PORT     STATE SERVICE VERSION
80/tcp   open  http    SimpleHTTPServer 0.6 (Python 3.12.16)
|_http-server-header: SimpleHTTP/0.6 Python/3.12.16
|_http-title: intranet
8080/tcp open  http    SimpleHTTPServer 0.6 (Python 3.12.16)
|_http-title: intranet
|_http-server-header: SimpleHTTP/0.6 Python/3.12.16
MAC Address: 36:CB:18:F0:F1:34 (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 7.19 seconds
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093030.internal_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
