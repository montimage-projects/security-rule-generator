# attack-x64.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:52Z; regenerate with: cyberlab doc <lab> attack-x64.pcap -->

One connection to 4447: a 4-byte length in its own segment, then the x64 metsrv stage whose DOS header carries the x64 MZ bootstrap (pop r10).

| | |
|---|---|
| Mission | Capture the Metasploit Meterpreter stage transfer (windows x86 and x64, python, osx x64 reverse_tcp) from a real multi/handler to a non-executing stager emulator, and a benign trace of length-prefixed file transfers |
| Standards | [T1105](https://attack.mitre.org/techniques/T1105/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) |
| Lab | `1093040.meterpreter_stage` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:56:28Z |
| Frames | 64 (ether, pcap) |
| Duration | 25.941425 seconds (first packet 2026-12-03 09:55:59.137019 UTC) |
| Size | 269764 bytes |
| SHA-256 | `ed9a5dec65ec30387fb85399ebd6d5d9b8e9b8887486e6846d1797181e7490e7` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n1 -- "36 frames" --> n0
  n0 -- "28 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `be:3c:8d:40:65:eb` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 28 | 36 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `5e:55:6b:c9:4f:01` | `victim` (built from `victim-image/`) | 36 | 28 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer (attack.mitre.org/techniques/T1105/, fetched 2026-12-03 |
| ATT&CK technique | [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port (fetched 2026-12-03 |
| ATT&CK technique | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File (fetched 2026-12-03 |
| Other | — | the stage is pulled onto the victim) |
| Other | — | handler port 4444) |
| Other | — | how the stager started, not on the wire) |
| Other | — | no CVE (no vulnerability: the victim runs the file) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Metasploit Framework 6.5.13 sources (lib/msf/core/payload/stager.rb, windows/meterpreter_loader.rb, python/reverse_tcp.rb) -> the real exploit/multi/handler serves each payload; a stager emulator connects as the stager would and reads the stage, never executing it (departure: no code runs on a victim and no session follows)

## What it contains

- **Protocol:** TCP (Meterpreter staging, no application protocol)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093040, 1093041, 1093042, 1093043
- **Mission scope:** the session stage of a Metasploit reverse_tcp Meterpreter over cleartext TCP (handler ports 4444-4447), for Snort 3 rules sids 1093040-1093043 (issue #90, CIC-IDS2017 "Infiltration": Windows Vista victim compromised with Metasploit, Meterpreter reverse shell; Mac victim infected by a malicious file)
- **Requested:** 2026-12-03: one handler rc per mode (the combined rc never opened 4446); added attack-x64.pcap (windows/x64/meterpreter/reverse_tcp)

### Exchange

30 of 64 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 32938 → 4447 [SYN]
  p1-->>p0: [2] 0.000 s TCP 4447 → 32938 [RST, ACK]
  p0->>p1: [3] 2.001 s TCP 32948 → 4447 [SYN]
  p1-->>p0: [4] 2.001 s TCP 4447 → 32948 [RST, ACK]
  p0->>p1: [5] 4.002 s TCP 32950 → 4447 [SYN]
  p1-->>p0: [6] 4.002 s TCP 4447 → 32950 [RST, ACK]
  p0->>p1: [7] 6.002 s TCP 36756 → 4447 [SYN]
  p1-->>p0: [8] 6.002 s TCP 4447 → 36756 [RST, ACK]
  p0->>p1: [9] 8.003 s TCP 36768 → 4447 [SYN]
  p1-->>p0: [10] 8.003 s TCP 4447 → 36768 [RST, ACK]
  p0->>p1: [11] 10.004 s TCP 36780 → 4447 [SYN]
  p1-->>p0: [12] 10.004 s TCP 4447 → 36780 [RST, ACK]
  p0->>p1: [13] 12.004 s TCP 36796 → 4447 [SYN]
  p1-->>p0: [14] 12.004 s TCP 4447 → 36796 [RST, ACK]
  p0->>p1: [15] 14.005 s TCP 36802 → 4447 [SYN]
  p1-->>p0: [16] 14.005 s TCP 4447 → 36802 [RST, ACK]
  p0->>p1: [17] 16.006 s TCP 36942 → 4447 [SYN]
  p1-->>p0: [18] 16.006 s TCP 4447 → 36942 [RST, ACK]
  p0->>p1: [19] 18.006 s TCP 36956 → 4447 [SYN]
  p1-->>p0: [20] 18.006 s TCP 4447 → 36956 [RST, ACK]
  p0->>p1: [21] 20.007 s TCP 36960 → 4447 [SYN]
  p1-->>p0: [22] 20.007 s TCP 4447 → 36960 [RST, ACK]
  p0->>p1: [23] 22.008 s TCP 36974 → 4447 [SYN]
  p1-->>p0: [24] 22.008 s TCP 4447 → 36974 [RST, ACK]
  p0->>p1: [25] 24.008 s TCP 36984 → 4447 [SYN]
  p1-->>p0: [28] 24.190 s TCP 4447 → 36984 [PSH, ACK]
  p1-->>p0: [30] 24.190 s TCP 4447 → 36984 [PSH, ACK]
  p1-->>p0: [32] 24.190 s TCP 4447 → 36984 [PSH, ACK]
  p1-->>p0: [34] 24.190 s TCP 4447 → 36984 [PSH, ACK]
  p1-->>p0: [35] 24.190 s TCP 4447 → 36984 [PSH, ACK]
  Note over p0,p1: 34 more frame(s) not drawn, 17 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25"]
  y-axis "frames"
  bar [2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 38, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 64
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:64 bytes:268716
  ip                                     frames:64 bytes:268716
    tcp                                  frames:64 bytes:268716
      data                               frames:18 bytes:263994
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                36 266 kB         28 1952 bytes      64 268 kB        0.000000000        25.9414
```

Packets (first 40 of 64) (`tshark -n -r attack-x64.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 32938 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808804535 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 32938 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   2.000839   172.22.0.2 → 172.22.0.1   TCP 74 32948 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808806536 TSecr=0 WS=128
    4   2.000859   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 32948 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   4.001636   172.22.0.2 → 172.22.0.1   TCP 74 32950 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808808537 TSecr=0 WS=128
    6   4.001656   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 32950 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   6.002289   172.22.0.2 → 172.22.0.1   TCP 74 36756 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808810537 TSecr=0 WS=128
    8   6.002310   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36756 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   8.002952   172.22.0.2 → 172.22.0.1   TCP 74 36768 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808812538 TSecr=0 WS=128
   10   8.002971   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36768 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11  10.003730   172.22.0.2 → 172.22.0.1   TCP 74 36780 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808814539 TSecr=0 WS=128
   12  10.003755   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36780 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13  12.004341   172.22.0.2 → 172.22.0.1   TCP 74 36796 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808816539 TSecr=0 WS=128
   14  12.004359   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36796 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15  14.004934   172.22.0.2 → 172.22.0.1   TCP 74 36802 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808818540 TSecr=0 WS=128
   16  14.004952   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36802 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17  16.005577   172.22.0.2 → 172.22.0.1   TCP 74 36942 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808820541 TSecr=0 WS=128
   18  16.005595   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36942 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19  18.006216   172.22.0.2 → 172.22.0.1   TCP 74 36956 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808822541 TSecr=0 WS=128
   20  18.006236   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36956 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21  20.006930   172.22.0.2 → 172.22.0.1   TCP 74 36960 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808824542 TSecr=0 WS=128
   22  20.006948   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36960 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23  22.007689   172.22.0.2 → 172.22.0.1   TCP 74 36974 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808826543 TSecr=0 WS=128
   24  22.007707   172.22.0.1 → 172.22.0.2   TCP 54 4447 → 36974 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25  24.008478   172.22.0.2 → 172.22.0.1   TCP 74 36984 → 4447 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808828544 TSecr=0 WS=128
   26  24.008495   172.22.0.1 → 172.22.0.2   TCP 74 4447 → 36984 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125165183 TSecr=2808828544 WS=128
   27  24.008507   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2808828544 TSecr=4125165183
   28  24.189974   172.22.0.1 → 172.22.0.2   TCP 70 4447 → 36984 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=4 TSval=4125165364 TSecr=2808828544
   29  24.190003   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=5 Win=64256 Len=0 TSval=2808828725 TSecr=4125165364
   30  24.190327   172.22.0.1 → 172.22.0.2   TCP 7306 4447 → 36984 [PSH, ACK] Seq=5 Ack=1 Win=65280 Len=7240 TSval=4125165364 TSecr=2808828725
   31  24.190337   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=7245 Win=78592 Len=0 TSval=2808828725 TSecr=4125165364
   32  24.190344   172.22.0.1 → 172.22.0.2   TCP 7306 4447 → 36984 [PSH, ACK] Seq=7245 Ack=1 Win=65280 Len=7240 TSval=4125165364 TSecr=2808828725
   33  24.190348   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=14485 Win=93056 Len=0 TSval=2808828725 TSecr=4125165364
   34  24.190352   172.22.0.1 → 172.22.0.2   TCP 14546 4447 → 36984 [PSH, ACK] Seq=14485 Ack=1 Win=65280 Len=14480 TSval=4125165364 TSecr=2808828725
   35  24.190355   172.22.0.1 → 172.22.0.2   TCP 3874 4447 → 36984 [PSH, ACK] Seq=28965 Ack=1 Win=65280 Len=3808 TSval=4125165364 TSecr=2808828725
   36  24.190373   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=32773 Win=93056 Len=0 TSval=2808828725 TSecr=4125165364
   37  24.190383   172.22.0.1 → 172.22.0.2   TCP 10202 4447 → 36984 [PSH, ACK] Seq=32773 Ack=1 Win=65280 Len=10136 TSval=4125165364 TSecr=2808828725
   38  24.190387   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=42909 Win=88192 Len=0 TSval=2808828725 TSecr=4125165364
   39  24.190390   172.22.0.1 → 172.22.0.2   TCP 22698 4447 → 36984 [PSH, ACK] Seq=42909 Ack=1 Win=65280 Len=22632 TSval=4125165364 TSecr=2808828725
   40  24.190394   172.22.0.2 → 172.22.0.1   TCP 66 36984 → 4447 [ACK] Seq=1 Ack=65541 Win=68096 Len=0 TSval=2808828725 TSecr=4125165364
… 24 more
```

</details>

## Mechanism: Metasploit Meterpreter stage transfer (reverse_tcp)

**Who is who:** the `victim` service plays the attacker's Metasploit multi/handler (it listens on 4444-4447 and sends the stage); the `generator` service plays the compromised host's stager (it connects out and reads the stage, never executing it). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant H as Compromised host (stager emulator)
  participant M as Attacker (Metasploit multi/handler)
  H->>M: TCP connect to 4444
  M-->>H: 4-byte stage length
  M-->>H: Meterpreter stage (metsrv DLL with MZ bootstrap)
  Note over H: a real stager jumps into the stage, the emulator stops here
```

A user runs a small Metasploit stager (a downloaded file, an infected disk). The stager connects back to the attacker's handler, reads a length and then the much larger Meterpreter stage and runs it in memory. For windows/meterpreter/reverse_tcp the stage is the metsrv DLL whose DOS header is overwritten with a bootstrap that starts with "MZ" (dec ebp; pop edx) and calls the ReflectiveLoader; for python it is base64 of zlib-compressed Python; for osx x64 a small intermediate stage then a Mach-O image. A detector looks at what the handler sends first on a connection that carries no application protocol.

### In this trace

```mermaid
sequenceDiagram
  participant H as Stager emulator
  participant M as multi/handler 4447
  H->>M: SYN, connect
  M-->>H: length (4 bytes LE) + MZ 41 52 55 48 89 E5 48 83 EC 20 ...
```

### References

- [Metasploit stager.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/stager.rb) - handle_connection: stage sent over the connection
- [Metasploit meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/meterpreter_loader.rb) - MZ bootstrap patched into the DOS header
- [Metasploit meterpreter_loader_x64.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/x64/meterpreter_loader_x64.rb) - x64 MZ bootstrap (pop r10)
- [Metasploit osx x64 meterpreter stage](https://github.com/rapid7/metasploit-framework/blob/master/modules/payloads/stages/osx/x64/meterpreter.rb) - mid-stager (mmap, recvfrom) then the Mach-O
- [Metasploit python reverse_tcp.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/python/reverse_tcp.rb) - big-endian length, exec(zlib.decompress(base64.b64decode(d)))
- [MITRE ATT&CK T1105](https://attack.mitre.org/techniques/T1105/) - Ingress Tool Transfer
- [MITRE ATT&CK T1571](https://attack.mitre.org/techniques/T1571/) - Non-Standard Port
- [MITRE ATT&CK T1204.002](https://attack.mitre.org/techniques/T1204/002/) - User Execution: Malicious File

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.srcport == 4447 && tcp.payload contains 4d:5a:41:52:55:48:89:e5:48:83:ec:20", "min": 1, "claim": "x64 stage starts with the MZ bootstrap of meterpreter_loader_x64.rb (pop r10; push r10; push rbp; mov rbp,rsp; sub rsp,32)"},
  {"filter": "tcp.srcport == 4447 && tcp.len == 4", "min": 1, "claim": "the 4-byte stage length goes in its own segment"},
  {"filter": "tcp.dstport == 4447 && tcp.len > 0", "max": 0, "claim": "the stager sends no data"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 64 frames (1..20000)
- PASS 'tcp.srcport == 4447 && tcp.payload contains 4d:5a:41:52:55:48:89:e5:48:83:ec:20' matches 1 frame(s), expected 1..∞ [claim: x64 stage starts with the MZ bootstrap of meterpreter_loader_x64.rb (pop r10; push r10; push rbp; mov rbp,rsp; sub rsp,32)]
- PASS 'tcp.srcport == 4447 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: the 4-byte stage length goes in its own segment]
- PASS 'tcp.dstport == 4447 && tcp.len > 0' matches 0 frame(s), expected 0..0 [claim: the stager sends no data]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-x64"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-x64.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-x64.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - the stage bytes must come from the real handler; the emulator reproduces the stager's socket behaviour exactly (connect, read)
- **Server/client:** victim (handler) built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 (Metasploit 6.5.13, 2026-11-26) + two benign PEs from python:3.12-slim pip; generator python:3.12-slim sha256:5e2bdb1b0d54
- **Command:** `cyberlab run <lab> attack-x64`
- **Environment:** `MODE=attack-x64`, `PCAP=attack-x64`, `CYBERLAB_TIMEOUT=1800`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-x64.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/stager_emulator.py` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `cyberlab-1093040-meterpreter-stage-victim:latest` | `sha256:d08b19c966a8` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | `sha256:c8fdedcdbfa6` | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `7412ecf71479b60a…` | same |
| [`gen/stager_emulator.py`](../gen/stager_emulator.py) | `f866da3377529b37…` | same |
| [`handler/benign_server.py`](../handler/benign_server.py) | `aa2b15afce0f68ef…` | same |
| [`handler/handler-attack-osx.rc`](../handler/handler-attack-osx.rc) | `5b40d784691e0f66…` | same |
| [`handler/handler-attack-python.rc`](../handler/handler-attack-python.rc) | `5dbbeb27e462ed64…` | same |
| [`handler/handler-attack-x64.rc`](../handler/handler-attack-x64.rc) | `6a128b561524d477…` | same |
| [`handler/handler-attack.rc`](../handler/handler-attack.rc) | `514adf780e1c9c76…` | same |
| [`handler/start.sh`](../handler/start.sh) | `f32a0d0e6db1d9b4…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `8384b07c2ddf2586…` | same |

Generator output (last 2 lines of [`attack-x64.generator.log`](attack-x64.generator.log)):

```text
port 4447: length 262330, got 262330, head b'MZARUH\x89\xe5H\x83\xec H\x83\xe4\xf0', sha256 867273efd4b8371009dac90f03a1299169c2140c688337121eb5ac5c082013f8
done attack-x64
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093040.meterpreter_stage`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-x64` with the copy as `<lab-dir>`. It regenerates `out/attack-x64.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
