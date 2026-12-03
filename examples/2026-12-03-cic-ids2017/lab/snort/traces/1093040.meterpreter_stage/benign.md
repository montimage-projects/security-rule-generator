# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:52Z; regenerate with: cyberlab doc <lab> benign.pcap -->

3 connections to a file service on 4444 answering with a length-prefixed benign PE, 3 to 4445 answering with base64(zlib(benign Python)), one HTTP download of a benign PE.

| | |
|---|---|
| Mission | Capture the Metasploit Meterpreter stage transfer (windows x86 and x64, python, osx x64 reverse_tcp) from a real multi/handler to a non-executing stager emulator, and a benign trace of length-prefixed file transfers |
| Standards | [T1105](https://attack.mitre.org/techniques/T1105/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) |
| Lab | `1093040.meterpreter_stage` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:58:15Z |
| Frames | 118 (ether, pcap) |
| Duration | 6.021795 seconds (first packet 2026-12-03 09:57:54.377776 UTC) |
| Size | 424310 bytes |
| SHA-256 | `c7442147865c1e89218b43693571552c98ef487821b18c0f379015c6c1d8f180` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) talks to **Server `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n1 -- "60 frames" --> n0
  n0 -- "58 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `c2:69:29:d3:aa:05` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 58 | 60 | Docker, while the lab ran |
| Server | `172.22.0.1` | `66:13:bc:0a:e6:fd` | `victim` (built from `victim-image/`) | 60 | 58 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 118 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 55096 → 4444 [SYN]
  p1-->>p0: [4] 0.000 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [6] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [8] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [10] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [12] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [14] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [15] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p1-->>p0: [16] 0.001 s TCP 4444 → 55096 [PSH, ACK]
  p0->>p1: [22] 1.001 s TCP 55106 → 4444 [SYN]
  p1-->>p0: [25] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [27] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [29] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [31] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [33] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [35] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [36] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p1-->>p0: [37] 1.002 s TCP 4444 → 55106 [PSH, ACK]
  p0->>p1: [42] 2.003 s TCP 55120 → 4444 [SYN]
  p1-->>p0: [45] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [47] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [49] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [51] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [53] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [55] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [57] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p1-->>p0: [58] 2.004 s TCP 4444 → 55120 [PSH, ACK]
  p0->>p1: [64] 3.005 s TCP 39412 → 4445 [SYN]
  p1-->>p0: [67] 3.005 s TCP 4445 → 39412 [PSH, ACK]
  p1-->>p0: [69] 3.005 s TCP 4445 → 39412 [PSH, ACK]
  Note over p0,p1: 88 more frame(s) not drawn, 71 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [21, 0, 20, 0, 22, 0, 10, 0, 10, 0, 10, 0, 25]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 116
  "HTTP" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:118 bytes:422398
  ip                                     frames:118 bytes:422398
    tcp                                  frames:118 bytes:422398
      data                               frames:30 bytes:324504
      http                               frames:2 bytes:13710
        data                             frames:1 bytes:13522
          tcp.segments                   frames:1 bytes:13522
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                60 418 kB         58 4006 bytes     118 422 kB        0.000000000         6.0218
```

Packets (first 40 of 118) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 55096 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808919776 TSecr=0 WS=128
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 55096 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125256415 TSecr=2808919776 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2808919776 TSecr=4125256415
    4   0.000481   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55096 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=7240 TSval=4125256415 TSecr=2808919776
    5   0.000506   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=7241 Win=78592 Len=0 TSval=2808919776 TSecr=4125256415
    6   0.000518   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55096 [PSH, ACK] Seq=7241 Ack=1 Win=65280 Len=7240 TSval=4125256415 TSecr=2808919776
    7   0.000525   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=14481 Win=93056 Len=0 TSval=2808919776 TSecr=4125256415
    8   0.000542   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55096 [PSH, ACK] Seq=14481 Ack=1 Win=65280 Len=14480 TSval=4125256415 TSecr=2808919776
    9   0.000550   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=28961 Win=88576 Len=0 TSval=2808919776 TSecr=4125256415
   10   0.000553   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55096 [PSH, ACK] Seq=28961 Ack=1 Win=65280 Len=14480 TSval=4125256415 TSecr=2808919776
   11   0.000559   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=43441 Win=75776 Len=0 TSval=2808919776 TSecr=4125256415
   12   0.000564   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55096 [PSH, ACK] Seq=43441 Ack=1 Win=65280 Len=2896 TSval=4125256415 TSecr=2808919776
   13   0.000570   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=46337 Win=73216 Len=0 TSval=2808919776 TSecr=4125256415
   14   0.000573   172.22.0.1 → 172.22.0.2   TCP 29026 4444 → 55096 [PSH, ACK] Seq=46337 Ack=1 Win=65280 Len=28960 TSval=4125256415 TSecr=2808919776
   15   0.000581   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55096 [PSH, ACK] Seq=75297 Ack=1 Win=65280 Len=2896 TSval=4125256415 TSecr=2808919776
   16   0.000585   172.22.0.1 → 172.22.0.2   TCP 19670 4444 → 55096 [PSH, ACK] Seq=78193 Ack=1 Win=65280 Len=19604 TSval=4125256415 TSecr=2808919776
   17   0.000605   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=78193 Win=41472 Len=0 TSval=2808919776 TSecr=4125256415
   18   0.000627   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55096 [FIN, ACK] Seq=97797 Ack=1 Win=65280 Len=0 TSval=4125256415 TSecr=2808919776
   19   0.000630   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [ACK] Seq=1 Ack=97797 Win=93056 Len=0 TSval=2808919776 TSecr=4125256415
   20   0.000772   172.22.0.2 → 172.22.0.1   TCP 66 55096 → 4444 [FIN, ACK] Seq=1 Ack=97798 Win=93056 Len=0 TSval=2808919777 TSecr=4125256415
   21   0.000782   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55096 [ACK] Seq=97798 Ack=2 Win=65280 Len=0 TSval=4125256416 TSecr=2808919777
   22   1.001375   172.22.0.2 → 172.22.0.1   TCP 74 55106 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2808920777 TSecr=0 WS=128
   23   1.001398   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 55106 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125257416 TSecr=2808920777 WS=128
   24   1.001418   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2808920777 TSecr=4125257416
   25   1.001879   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55106 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=7240 TSval=4125257417 TSecr=2808920777
   26   1.001923   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=7241 Win=78592 Len=0 TSval=2808920778 TSecr=4125257417
   27   1.001940   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55106 [PSH, ACK] Seq=7241 Ack=1 Win=65280 Len=7240 TSval=4125257417 TSecr=2808920777
   28   1.001952   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=14481 Win=93056 Len=0 TSval=2808920778 TSecr=4125257417
   29   1.001972   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55106 [PSH, ACK] Seq=14481 Ack=1 Win=65280 Len=14480 TSval=4125257417 TSecr=2808920778
   30   1.001985   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=28961 Win=88576 Len=0 TSval=2808920778 TSecr=4125257417
   31   1.001989   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55106 [PSH, ACK] Seq=28961 Ack=1 Win=65280 Len=14480 TSval=4125257417 TSecr=2808920778
   32   1.001996   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=43441 Win=75776 Len=0 TSval=2808920778 TSecr=4125257417
   33   1.002002   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55106 [PSH, ACK] Seq=43441 Ack=1 Win=65280 Len=2896 TSval=4125257417 TSecr=2808920778
   34   1.002009   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=46337 Win=73216 Len=0 TSval=2808920778 TSecr=4125257417
   35   1.002012   172.22.0.1 → 172.22.0.2   TCP 29026 4444 → 55106 [PSH, ACK] Seq=46337 Ack=1 Win=65280 Len=28960 TSval=4125257417 TSecr=2808920778
   36   1.002025   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55106 [PSH, ACK] Seq=75297 Ack=1 Win=65280 Len=2896 TSval=4125257417 TSecr=2808920778
   37   1.002031   172.22.0.1 → 172.22.0.2   TCP 19670 4444 → 55106 [PSH, ACK] Seq=78193 Ack=1 Win=65280 Len=19604 TSval=4125257417 TSecr=2808920778
   38   1.002072   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55106 [FIN, ACK] Seq=97797 Ack=1 Win=65280 Len=0 TSval=4125257417 TSecr=2808920778
   39   1.002159   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [ACK] Seq=1 Ack=97798 Win=27648 Len=0 TSval=2808920778 TSecr=4125257417
   40   1.002351   172.22.0.2 → 172.22.0.1   TCP 66 55106 → 4444 [FIN, ACK] Seq=1 Ack=97798 Win=93056 Len=0 TSval=2808920778 TSecr=4125257417
… 78 more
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
  participant C as Client
  participant S as Benign file service
  S-->>C: 4444: length + benign PE (t32.exe)
  S-->>C: 4445: length + base64(zlib(benign Python))
  C->>S: GET /w32.exe on 8080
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
  {"filter": "tcp.srcport == 4444 && tcp.payload contains 4d:5a", "min": 3, "claim": "benign PE sent length-prefixed on 4444 (near miss)"},
  {"filter": "tcp.srcport == 4445 && tcp.payload contains \"eJ\"", "min": 3, "claim": "benign base64(zlib default level) job on 4445 (near miss)"},
  {"filter": "http.request.uri == \"/w32.exe\"", "min": 1, "claim": "benign PE over HTTP"},
  {"filter": "tcp", "min": 1, "endpoints": 2},
  {"filter": "tcp.payload contains 4d:5a:e8:00:00:00:00:5b:52:45:55", "max": 0, "claim": "no meterpreter bootstrap"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 118 frames (1..20000)
- PASS 'tcp.srcport == 4444 && tcp.payload contains 4d:5a' matches 9 frame(s), expected 3..∞ [claim: benign PE sent length-prefixed on 4444 (near miss)]
- PASS 'tcp.srcport == 4445 && tcp.payload contains "eJ"' matches 6 frame(s), expected 3..∞ [claim: benign base64(zlib default level) job on 4445 (near miss)]
- PASS 'http.request.uri == "/w32.exe"' matches 1 frame(s), expected 1..∞ [claim: benign PE over HTTP]
- PASS 'tcp' matches 118 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.payload contains 4d:5a:e8:00:00:00:00:5b:52:45:55' matches 0 frame(s), expected 0..0 [claim: no meterpreter bootstrap]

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

- **Generator:** lab - the stage bytes must come from the real handler; the emulator reproduces the stager's socket behaviour exactly (connect, read)
- **Server/client:** victim (handler) built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 (Metasploit 6.5.13, 2026-11-26) + two benign PEs from python:3.12-slim pip; generator python:3.12-slim sha256:5e2bdb1b0d54
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=1800`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/stager_emulator.py` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/start.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `cyberlab-1093040-meterpreter-stage-victim:latest` | `sha256:cc946143f6e0` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 8 lines of [`benign.generator.log`](benign.generator.log)):

```text
port 4444: length 97792, got 97792, head b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00', sha256 6b4195e640a85ac32eb6f9628822a622057df1e459df7c17a12f97aeabc9415b
port 4444: length 97792, got 97792, head b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00', sha256 6b4195e640a85ac32eb6f9628822a622057df1e459df7c17a12f97aeabc9415b
port 4444: length 97792, got 97792, head b'MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00', sha256 6b4195e640a85ac32eb6f9628822a622057df1e459df7c17a12f97aeabc9415b
port 4445: length 9708, got 9708, head b'eJyN3c3KqElyHOC9', sha256 ee0747bf48ded1c7e830b4d82e8e0b15a3e21375a42ab0993293ba12f5aced6f
port 4445: length 9708, got 9708, head b'eJyN3c3KqElyHOC9', sha256 ee0747bf48ded1c7e830b4d82e8e0b15a3e21375a42ab0993293ba12f5aced6f
port 4445: length 9708, got 9708, head b'eJyN3c3KqElyHOC9', sha256 ee0747bf48ded1c7e830b4d82e8e0b15a3e21375a42ab0993293ba12f5aced6f
http w32.exe 91648 b'MZ'
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093040.meterpreter_stage`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
