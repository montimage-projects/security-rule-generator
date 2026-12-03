# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:41:01Z; regenerate with: cyberlab doc <lab> attack.pcap -->

The x86 stage: a 4-byte little-endian length (~207 KB) then the reflective-loader bootstrap 4d 5a e8 00 00 00 00 5b 52 45 55 89 e5 …; rule 1094030 fires.

| | |
|---|---|
| Mission | Traces of a Metasploit multi/handler staging a Windows Meterpreter reverse_tcp payload (x86 and x64) to a compromised host, and of a benign length-prefixed PE download, for Suricata rules 1094030-1094031 (Infiltration session stage) |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1095](https://attack.mitre.org/techniques/T1095/) |
| Lab | `msf-meterpreter` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:38:45Z |
| Frames | 54 (ether, pcap) |
| Duration | 50.168352 seconds (first packet 2026-12-03 10:37:49.723899 UTC) |
| Size | 211850 bytes |
| SHA-256 | `c557f9ba2e35d00042a47c9f20abd2e06e771df0c968437bdaba2fe215161536` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.22.0.1`** (lab service `victim`, `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9"]
  end
  n0 -- "27 frames" --> n1
  n1 -- "27 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `46:41:68:14:4e:74` | `generator` (`python:3.12-slim`) | 27 | 27 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `d6:55:f3:a4:87:fc` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 27 | 27 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File (https://attack.mitre.org/techniques/T1204/002/, fetched 2026-12-03) |
| ATT&CK technique | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol (https://attack.mitre.org/techniques/T1095/, fetched 2026-12-03) |
| Other | — | CVE: none — the session stage exploits no single CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** run the real Metasploit Framework 6.5.13 exploit/multi/handler with payload windows/meterpreter/reverse_tcp (attack) and windows/x64/meterpreter/reverse_tcp (attack-x64); a receive-only emulator opens the reverse connection and reads the 4-byte length prefix and the staged reflective DLL the handler sends ("Sending stage"), executing nothing (cyberlab safety rule 2)

## What it contains

- **Protocol:** TCP port 4444 (cleartext staged payload; no application dissector)
- **Made for:** suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094030, 1094031
- **Mission scope:** the Metasploit Meterpreter reverse_tcp staging transfer over cleartext TCP, for Suricata rules; one handler, one connecting host
- **Requested:** 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-x64.pcap, benign.pcap

### Exchange

30 of 54 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 44072 → 4444 [SYN]
  p1-->>p0: [2] 0.000 s TCP 4444 → 44072 [RST, ACK]
  p0->>p1: [3] 2.001 s TCP 44078 → 4444 [SYN]
  p1-->>p0: [4] 2.001 s TCP 4444 → 44078 [RST, ACK]
  p0->>p1: [5] 4.001 s TCP 58864 → 4444 [SYN]
  p1-->>p0: [6] 4.001 s TCP 4444 → 58864 [RST, ACK]
  p0->>p1: [7] 6.002 s TCP 58876 → 4444 [SYN]
  p1-->>p0: [8] 6.002 s TCP 4444 → 58876 [RST, ACK]
  p0->>p1: [9] 8.003 s TCP 58882 → 4444 [SYN]
  p1-->>p0: [10] 8.003 s TCP 4444 → 58882 [RST, ACK]
  p0->>p1: [11] 10.003 s TCP 58886 → 4444 [SYN]
  p1-->>p0: [12] 10.003 s TCP 4444 → 58886 [RST, ACK]
  p0->>p1: [13] 12.004 s TCP 58892 → 4444 [SYN]
  p1-->>p0: [14] 12.004 s TCP 4444 → 58892 [RST, ACK]
  p0->>p1: [15] 14.005 s TCP 35610 → 4444 [SYN]
  p1-->>p0: [16] 14.005 s TCP 4444 → 35610 [RST, ACK]
  p0->>p1: [17] 16.005 s TCP 35624 → 4444 [SYN]
  p1-->>p0: [18] 16.005 s TCP 4444 → 35624 [RST, ACK]
  p0->>p1: [19] 18.006 s TCP 35628 → 4444 [SYN]
  p1-->>p0: [20] 18.006 s TCP 4444 → 35628 [RST, ACK]
  p0->>p1: [21] 20.007 s TCP 35644 → 4444 [SYN]
  p1-->>p0: [24] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [26] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [28] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [29] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [31] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [34] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [36] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [38] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  p1-->>p0: [40] 20.119 s TCP 4444 → 35644 [PSH, ACK]
  Note over p0,p1: 24 more frame(s) not drawn, 19 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34", "36", "38", "40", "42", "44", "46", "48", "50"]
  y-axis "frames"
  bar [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 54
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:54 bytes:210962
  ip                                     frames:54 bytes:210962
    tcp                                  frames:54 bytes:210962
      data                               frames:14 bytes:208346
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                27 209 kB         27 1870 bytes      54 210 kB        0.000000000        50.1684
```

Packets (first 40 of 54) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 44072 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811315122 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 44072 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   2.000730   172.22.0.2 → 172.22.0.1   TCP 74 44078 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811317123 TSecr=0 WS=128
    4   2.000749   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 44078 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   4.001420   172.22.0.2 → 172.22.0.1   TCP 74 58864 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811319123 TSecr=0 WS=128
    6   4.001440   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 58864 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   6.002115   172.22.0.2 → 172.22.0.1   TCP 74 58876 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811321124 TSecr=0 WS=128
    8   6.002131   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 58876 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   8.002881   172.22.0.2 → 172.22.0.1   TCP 74 58882 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811323125 TSecr=0 WS=128
   10   8.002899   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 58882 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11  10.003478   172.22.0.2 → 172.22.0.1   TCP 74 58886 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811325125 TSecr=0 WS=128
   12  10.003497   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 58886 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13  12.004179   172.22.0.2 → 172.22.0.1   TCP 74 58892 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811327126 TSecr=0 WS=128
   14  12.004197   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 58892 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15  14.004812   172.22.0.2 → 172.22.0.1   TCP 74 35610 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811329127 TSecr=0 WS=128
   16  14.004829   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 35610 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17  16.005448   172.22.0.2 → 172.22.0.1   TCP 74 35624 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811331127 TSecr=0 WS=128
   18  16.005464   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 35624 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19  18.005987   172.22.0.2 → 172.22.0.1   TCP 74 35628 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811333128 TSecr=0 WS=128
   20  18.006005   172.22.0.1 → 172.22.0.2   TCP 54 4444 → 35628 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21  20.006586   172.22.0.2 → 172.22.0.1   TCP 74 35644 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811335129 TSecr=0 WS=128
   22  20.006605   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 35644 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127671768 TSecr=2811335129 WS=128
   23  20.006620   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811335129 TSecr=4127671768
   24  20.119068   172.22.0.1 → 172.22.0.2   TCP 70 4444 → 35644 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=4 TSval=4127671880 TSecr=2811335129
   25  20.119091   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=5 Win=64256 Len=0 TSval=2811335241 TSecr=4127671880
   26  20.119379   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 35644 [PSH, ACK] Seq=5 Ack=1 Win=65280 Len=7240 TSval=4127671880 TSecr=2811335241
   27  20.119389   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=7245 Win=78592 Len=0 TSval=2811335241 TSecr=4127671880
   28  20.119395   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 35644 [PSH, ACK] Seq=7245 Ack=1 Win=65280 Len=7240 TSval=4127671880 TSecr=2811335241
   29  20.119402   172.22.0.1 → 172.22.0.2   TCP 10202 4444 → 35644 [PSH, ACK] Seq=14485 Ack=1 Win=65280 Len=10136 TSval=4127671880 TSecr=2811335241
   30  20.119413   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=24621 Win=98688 Len=0 TSval=2811335241 TSecr=4127671880
   31  20.119416   172.22.0.1 → 172.22.0.2   TCP 4410 4444 → 35644 [PSH, ACK] Seq=24621 Ack=1 Win=65280 Len=4344 TSval=4127671880 TSecr=2811335241
   32  20.119417   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=14485 Win=93056 Len=0 TSval=2811335241 TSecr=4127671880
   33  20.119421   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=28965 Win=94464 Len=0 TSval=2811335241 TSecr=4127671880
   34  20.119426   172.22.0.1 → 172.22.0.2   TCP 3874 4444 → 35644 [PSH, ACK] Seq=28965 Ack=1 Win=65280 Len=3808 TSval=4127671880 TSecr=2811335241
   35  20.119430   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=32773 Win=90752 Len=0 TSval=2811335241 TSecr=4127671880
   36  20.119462   172.22.0.1 → 172.22.0.2   TCP 21786 4444 → 35644 [PSH, ACK] Seq=32773 Ack=1 Win=65280 Len=21720 TSval=4127671880 TSecr=2811335241
   37  20.119469   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=54493 Win=95744 Len=0 TSval=2811335241 TSecr=4127671880
   38  20.119471   172.22.0.1 → 172.22.0.2   TCP 11114 4444 → 35644 [PSH, ACK] Seq=54493 Ack=1 Win=65280 Len=11048 TSval=4127671880 TSecr=2811335241
   39  20.119475   172.22.0.2 → 172.22.0.1   TCP 66 35644 → 4444 [ACK] Seq=1 Ack=65541 Win=85120 Len=0 TSval=2811335241 TSecr=4127671880
   40  20.119499   172.22.0.1 → 172.22.0.2   TCP 32834 4444 → 35644 [PSH, ACK] Seq=65541 Ack=1 Win=65280 Len=32768 TSval=4127671880 TSecr=2811335241
… 14 more
```

</details>

## Mechanism: Metasploit Meterpreter reverse_tcp session stage (Infiltration)

**Who is who (ROLES):** in this lab the `victim` service is the **attacker's** Metasploit multi/handler (the TCP listener on 4444); the `generator` service is the **compromised host** (a stand-in for the CIC-IDS2017 Windows Vista victim) that opens the reverse connection. This inversion is because a reverse_tcp shell has the compromised host connect out to the attacker's listener. The `generator` reads the staged payload and executes nothing (cyberlab safety rule 2): only the bytes a detector sees are on the wire. Docker gives them new addresses on every run.

```mermaid
sequenceDiagram
  participant C as Compromised host (generator)
  participant H as Metasploit handler (victim service)
  C->>H: TCP connect to 4444 (reverse_tcp)
  H-->>C: 4-byte little-endian length, then the staged reflective-loader DLL (~207 KB)
  Note over C,H: the stage begins with the MZ bootstrap, the emulator discards it and never runs it
```

How it works: Metasploit's exploit/multi/handler, on accepting the reverse connection, sends a 4-byte length prefix then the second-stage payload (the metsrv reflective DLL). The stage begins with a tiny bootstrap: for x86 `4d 5a e8 00 00 00 00 5b 52 45 55 89 e5` (dec ebp 'M', pop edx 'Z', call $+5, pop ebx, ..., then add ebx,<ReflectiveLoader offset>); for x64 `4d 5a 41 52 55 48 89 e5 48 83 ec 20` (MZ, push r10, push rbp, mov rbp rsp, sub rsp 32). What a detector keys on: that bootstrap, which no ordinary PE download carries (a normal PE starts `4d 5a 90 00`). Rules 1094030 (x86) and 1094031 (x64).

### In this trace

```mermaid
sequenceDiagram
  participant C as Compromised host
  participant H as MSF handler (x86)
  C->>H: connect 4444
  H-->>C: len(207031) + stage 4d 5a e8 00 00 00 00 5b ...
```
Real MSF 6.5.13 windows/meterpreter/reverse_tcp stage; rule 1094030 fires.

### References

- [MITRE ATT&CK T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) — the compromise via a downloaded file
- [MITRE ATT&CK T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) — the raw-TCP C2 channel
- [Metasploit Framework](https://github.com/rapid7/metasploit-framework) — lib/msf/core/payload/windows/meterpreter_loader.rb (x86) and x64/meterpreter_loader.rb (the asm_invoke_metsrv bootstrap)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 4444", "min": 1, "endpoints": 2},
  {"filter": "frame contains 4d:5a:e8:00:00:00:00:5b:52:45:55:89:e5", "min": 1, "claim": "the x86 Meterpreter reflective-loader bootstrap is on the wire"},
  {"filter": "tcp.len > 1000", "min": 1, "claim": "the ~207 KB stage is transferred"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 54 frames (1..20000)
- PASS 'tcp.port == 4444' matches 54 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'frame contains 4d:5a:e8:00:00:00:00:5b:52:45:55:89:e5' matches 1 frame(s), expected 1..∞ [claim: the x86 Meterpreter reflective-loader bootstrap is on the wire]
- PASS 'tcp.len > 1000' matches 12 frame(s), expected 1..∞ [claim: the ~207 KB stage is transferred]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the staged bytes must be the real handler's, with real TCP framing; a crafted trace could not prove the signature matches current Metasploit
- **Server/client:** victim metasploitframework/metasploit-framework@sha256:c8fded… (Metasploit 6.5.13, the attacker's handler); generator python:3.12-slim stdlib emulator (the compromised host)
- **Stand-ins:** none (addresses are Docker's; the rule keys on payload bytes, not addresses)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 4444` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/emu.py victim` |
| victim | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | `sh /lab/victim.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `metasploitframework/metasploit-framework:latest` | `sha256:c8fdedcdbfa6` | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_server.py`](../benign_server.py) | `d4b3078020f34b61…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `276d6b2177d48fea…` | same |
| [`emu.py`](../emu.py) | `d38fddbe18ed6e89…` | same |
| [`victim.sh`](../victim.sh) | `8b597554d4f94f8c…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
received 207422 bytes, length prefix 207031, stage starts 4d5ae8000000005b52455589e581c3a8500000ff
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`msf-meterpreter`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
