# attack-osx.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:52Z; regenerate with: cyberlab doc <lab> attack-osx.pcap -->

One connection to 4446: the osx x64 intermediate stage and the Mach-O Meterpreter.

| | |
|---|---|
| Mission | Capture the Metasploit Meterpreter stage transfer (windows x86 and x64, python, osx x64 reverse_tcp) from a real multi/handler to a non-executing stager emulator, and a benign trace of length-prefixed file transfers |
| Standards | [T1105](https://attack.mitre.org/techniques/T1105/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) |
| Lab | `1093040.meterpreter_stage` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:57:46Z |
| Frames | 106 (ether, pcap) |
| Duration | 29.418320 seconds (first packet 2026-12-03 09:57:13.356112 UTC) |
| Size | 913885 bytes |
| SHA-256 | `1f76a36e5272c2c08108d027d3480d513376770ca53d45286e400a8e853494fa` |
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
  n1 -- "57 frames" --> n0
  n0 -- "49 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `ba:f4:4e:df:b7:78` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 49 | 57 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `f2:ce:10:0c:58:bb` | `victim` (built from `victim-image/`) | 57 | 49 | Docker, while the lab ran |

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
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Infiltration (Metasploit stage) -> attack.pcap, attack-python.pcap, attack-osx.pcap, benign.pcap

### Exchange

30 of 106 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 45532 → 4446 [SYN]
  p1-->>p0: [2] 0.000 s TCP 4446 → 45532 [RST, ACK]
  p0->>p1: [3] 2.001 s TCP 45544 → 4446 [SYN]
  p1-->>p0: [4] 2.001 s TCP 4446 → 45544 [RST, ACK]
  p0->>p1: [5] 4.001 s TCP 45548 → 4446 [SYN]
  p1-->>p0: [6] 4.001 s TCP 4446 → 45548 [RST, ACK]
  p0->>p1: [7] 6.002 s TCP 45550 → 4446 [SYN]
  p1-->>p0: [8] 6.002 s TCP 4446 → 45550 [RST, ACK]
  p0->>p1: [9] 8.002 s TCP 45558 → 4446 [SYN]
  p1-->>p0: [10] 8.002 s TCP 4446 → 45558 [RST, ACK]
  p0->>p1: [11] 10.003 s TCP 54278 → 4446 [SYN]
  p1-->>p0: [12] 10.003 s TCP 4446 → 54278 [RST, ACK]
  p0->>p1: [13] 12.004 s TCP 54280 → 4446 [SYN]
  p1-->>p0: [14] 12.004 s TCP 4446 → 54280 [RST, ACK]
  p0->>p1: [15] 14.005 s TCP 54284 → 4446 [SYN]
  p1-->>p0: [16] 14.005 s TCP 4446 → 54284 [RST, ACK]
  p0->>p1: [17] 16.005 s TCP 54292 → 4446 [SYN]
  p1-->>p0: [18] 16.005 s TCP 4446 → 54292 [RST, ACK]
  p0->>p1: [19] 18.006 s TCP 54294 → 4446 [SYN]
  p1-->>p0: [20] 18.006 s TCP 4446 → 54294 [RST, ACK]
  p0->>p1: [21] 20.007 s TCP 34178 → 4446 [SYN]
  p1-->>p0: [22] 20.007 s TCP 4446 → 34178 [RST, ACK]
  p0->>p1: [23] 22.007 s TCP 34194 → 4446 [SYN]
  p1-->>p0: [26] 22.214 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [28] 22.414 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [30] 22.414 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [32] 22.414 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [34] 22.414 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [36] 22.415 s TCP 4446 → 34194 [PSH, ACK]
  p1-->>p0: [38] 22.415 s TCP 4446 → 34194 [PSH, ACK]
  Note over p0,p1: 76 more frame(s) not drawn, 41 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29"]
  y-axis "frames"
  bar [2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 76, 0, 0, 0, 0, 5, 2, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 106
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:106 bytes:912165
  ip                                     frames:106 bytes:912165
    tcp                                  frames:106 bytes:912165
      data                               frames:39 bytes:907516
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                57 908 kB         49 3330 bytes     106 912 kB        0.000000000        29.4183
```

Packets (first 40 of 106) (`tshark -n -r attack-osx.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 45532 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808878754 TSecr=0 WS=128
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 45532 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   2.000741   172.22.0.2 → 172.22.0.1   TCP 74 45544 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808880755 TSecr=0 WS=128
    4   2.000761   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 45544 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   4.001282   172.22.0.2 → 172.22.0.1   TCP 74 45548 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808882755 TSecr=0 WS=128
    6   4.001309   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 45548 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   6.001867   172.22.0.2 → 172.22.0.1   TCP 74 45550 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808884756 TSecr=0 WS=128
    8   6.001888   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 45550 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   8.002457   172.22.0.2 → 172.22.0.1   TCP 74 45558 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808886757 TSecr=0 WS=128
   10   8.002477   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 45558 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11  10.003197   172.22.0.2 → 172.22.0.1   TCP 74 54278 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808888757 TSecr=0 WS=128
   12  10.003216   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 54278 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13  12.003908   172.22.0.2 → 172.22.0.1   TCP 74 54280 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808890758 TSecr=0 WS=128
   14  12.003925   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 54280 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15  14.004639   172.22.0.2 → 172.22.0.1   TCP 74 54284 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808892759 TSecr=0 WS=128
   16  14.004657   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 54284 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17  16.005318   172.22.0.2 → 172.22.0.1   TCP 74 54292 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808894759 TSecr=0 WS=128
   18  16.005333   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 54292 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19  18.005961   172.22.0.2 → 172.22.0.1   TCP 74 54294 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808896760 TSecr=0 WS=128
   20  18.005975   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 54294 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21  20.006599   172.22.0.2 → 172.22.0.1   TCP 74 34178 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808898761 TSecr=0 WS=128
   22  20.006626   172.22.0.1 → 172.22.0.2   TCP 54 4446 → 34178 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23  22.007435   172.22.0.2 → 172.22.0.1   TCP 74 34194 → 4446 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808900762 TSecr=0 WS=128
   24  22.007464   172.22.0.1 → 172.22.0.2   TCP 74 4446 → 34194 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125237401 TSecr=2808900762 WS=128
   25  22.007488   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2808900762 TSecr=4125237401
   26  22.213763   172.22.0.1 → 172.22.0.2   TCP 280 4446 → 34194 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=214 TSval=4125237607 TSecr=2808900762
   27  22.213792   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=215 Win=64128 Len=0 TSval=2808900968 TSecr=4125237607
   28  22.414322   172.22.0.1 → 172.22.0.2   TCP 7306 4446 → 34194 [PSH, ACK] Seq=215 Ack=1 Win=65280 Len=7240 TSval=4125237807 TSecr=2808900968
   29  22.414357   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=7455 Win=78592 Len=0 TSval=2808901169 TSecr=4125237807
   30  22.414363   172.22.0.1 → 172.22.0.2   TCP 7306 4446 → 34194 [PSH, ACK] Seq=7455 Ack=1 Win=65280 Len=7240 TSval=4125237807 TSecr=2808900968
   31  22.414366   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=14695 Win=93056 Len=0 TSval=2808901169 TSecr=4125237807
   32  22.414373   172.22.0.1 → 172.22.0.2   TCP 14546 4446 → 34194 [PSH, ACK] Seq=14695 Ack=1 Win=65280 Len=14480 TSval=4125237808 TSecr=2808901169
   33  22.414377   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=29175 Win=88576 Len=0 TSval=2808901169 TSecr=4125237808
   34  22.414378   172.22.0.1 → 172.22.0.2   TCP 754 4446 → 34194 [PSH, ACK] Seq=29175 Ack=1 Win=65280 Len=688 TSval=4125237808 TSecr=2808901169
   35  22.414381   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=29863 Win=87936 Len=0 TSval=2808901169 TSecr=4125237808
   36  22.414601   172.22.0.1 → 172.22.0.2   TCP 21786 4446 → 34194 [PSH, ACK] Seq=29863 Ack=1 Win=65280 Len=21720 TSval=4125237808 TSecr=2808901169
   37  22.414608   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=51583 Win=95744 Len=0 TSval=2808901169 TSecr=4125237808
   38  22.414610   172.22.0.1 → 172.22.0.2   TCP 11114 4446 → 34194 [PSH, ACK] Seq=51583 Ack=1 Win=65280 Len=11048 TSval=4125237808 TSecr=2808901169
   39  22.414613   172.22.0.2 → 172.22.0.1   TCP 66 34194 → 4446 [ACK] Seq=1 Ack=62631 Win=85120 Len=0 TSval=2808901169 TSecr=4125237808
   40  22.414636   172.22.0.1 → 172.22.0.2   TCP 32834 4446 → 34194 [PSH, ACK] Seq=62631 Ack=1 Win=65280 Len=32768 TSval=4125237808 TSecr=2808901169
… 66 more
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
  participant M as multi/handler 4446
  M-->>H: intermediate stage + Mach-O (CF FA ED FE)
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
  {"filter": "tcp.srcport == 4446 && tcp.payload contains cf:fa:ed:fe", "min": 1, "claim": "Mach-O 64-bit magic in the stage"},
  {"filter": "tcp.dstport == 4446 && tcp.len > 0", "max": 0, "claim": "the stager sends no data"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 106 frames (1..20000)
- PASS 'tcp.srcport == 4446 && tcp.payload contains cf:fa:ed:fe' matches 2 frame(s), expected 1..∞ [claim: Mach-O 64-bit magic in the stage]
- PASS 'tcp.dstport == 4446 && tcp.len > 0' matches 0 frame(s), expected 0..0 [claim: the stager sends no data]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-osx"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-osx.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-osx.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - the stage bytes must come from the real handler; the emulator reproduces the stager's socket behaviour exactly (connect, read)
- **Server/client:** victim (handler) built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 (Metasploit 6.5.13, 2026-11-26) + two benign PEs from python:3.12-slim pip; generator python:3.12-slim sha256:5e2bdb1b0d54
- **Command:** `cyberlab run <lab> attack-osx`
- **Environment:** `MODE=attack-osx`, `PCAP=attack-osx`, `CYBERLAB_TIMEOUT=1800`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-osx.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/stager_emulator.py` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093040-meterpreter-stage-victim:latest` | `sha256:461616a72858` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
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

Generator output (last 2 lines of [`attack-osx.generator.log`](attack-osx.generator.log)):

```text
port 4446: got 904857 bytes, head b'WH1\xffH\xc7\xc6\xd0s\x00\x00H\xc7\xc2\x07\x00', sha256 e269e2c058302be653ab44be427ca3b600941211d6cbbe0f088e29ceb79a5a85
done attack-osx
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093040.meterpreter_stage`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-osx` with the copy as `<lab-dir>`. It regenerates `out/attack-osx.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
