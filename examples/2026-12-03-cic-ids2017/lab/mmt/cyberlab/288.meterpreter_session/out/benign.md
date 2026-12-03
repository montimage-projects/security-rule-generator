# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:01Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Real executables (pip's distlib t32.exe and t64.exe launchers, an ELF) and a Python file sent through a length-prefixed echo service (the same length-then-data framing as a stager), the same files over HTTP, and a Windows telnet server sending the cmd.exe banner from port 23; rules 288-291 stay silent.

| | |
|---|---|
| Mission | Metasploit Meterpreter staging and session traffic over raw TCP (Windows x86/x64 and Python stages, TLV session packets, a cmd.exe reverse shell), and benign length-prefixed and HTTP transfers of real executables, for MMT rules 288-291 |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1095](https://attack.mitre.org/techniques/T1095/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1059.006](https://attack.mitre.org/techniques/T1059/006/) |
| Lab | `288.meterpreter_session` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:06:42Z |
| Frames | 202 (ether, pcap) |
| Duration | 6.026325 seconds (first packet 2026-12-03 10:06:21.312163 UTC) |
| Size | 716205 bytes |
| SHA-256 | `8863fb4bc960ba3020d6272fdb1ee46d486b649e4e1936d44a7ffd41876d63fb` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) talks to **Server `172.22.0.1`** (lab service `victim`, `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9"]
  end
  n0 -- "103 frames" --> n1
  n1 -- "99 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `12:9b:cd:54:88:9e` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 103 | 99 | Docker, while the lab ran |
| Server | `172.22.0.1` | `5e:e0:fd:81:11:dd` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 99 | 103 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File |
| ATT&CK technique | [T1105](https://attack.mitre.org/techniques/T1105/) | Ingress Tool Transfer |
| ATT&CK technique | [T1095](https://attack.mitre.org/techniques/T1095/) | Non-Application Layer Protocol |
| ATT&CK technique | [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port |
| ATT&CK technique | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | Windows Command Shell |
| ATT&CK technique | [T1059.006](https://attack.mitre.org/techniques/T1059/006/) | Python (attack.mitre.org, fetched 2026-12-03) |
| Other | — | CAPEC none mapped to the stage transfer (not checked further) |
| Other | — | no CVE (the victim runs the file itself) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Metasploit framework source at tag 4.15.0 (June 2017): lib/msf/core/payload/stager.rb (handle_connection), windows.rb (handle_intermediate_stage: [length].pack('V')), windows/meterpreter_loader.rb and windows/x64/meterpreter_loader.rb (bootstrap over the DOS header), python/reverse_tcp.rb ([length].pack('N'), exec), rex/post/meterpreter/packet.rb (XOR key + TLV) → mode attack runs the real msfconsole 6.5.13 multi/handler and the generator emulates the stagers (it reads the stage and the requests, executes nothing); mode attack-msf4 replays the 4.15 framing with an emulator; mode attack-shell runs the real shell_reverse_tcp handler and the generator sends the cmd.exe banner. Departure: no payload runs on the victim side (safety.md rule 2: no working reverse shell), so the session traffic of mode attack holds the handler's requests only, and attack-msf4 answers are emulated

## What it contains

- **Protocol:** Meterpreter over TCP (ports 443, 4444, 8001, 4445: the rules do not use ports); benign: TCP 4444 (length-prefixed echo), HTTP on 8080, telnet on 23
- **Made for:** mmt-rule-generator (issue #90 CIC-IDS2017 benchmark, blind writer): test_rule.sh --attack/--benign for rules 288 (reflective DLL stage), 289 (Python stage), 290 (TLV session packets), 291 (cmd.exe banner); probe_attrs.sh on tcp.p_payload tcp.payload_len tcp.src_port
- **Mission scope:** Metasploit staged reverse_tcp payloads (Meterpreter stage transfer, Meterpreter TLV session, Windows command shell) between a compromised host and the attacker's handler over raw TCP, for mmt-security rules (issue #90, CIC-IDS2017 Thursday Infiltration)
- **Requested:** 2026-12-03: issue #90 Infiltration, Metasploit stage and session rules 288-291 → attack.pcap, attack-msf4.pcap, attack-shell.pcap, benign.pcap

### Exchange

30 of 202 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 55492 → 4444 [SYN]
  p0->>p1: [4] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [6] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [8] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [10] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [12] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [14] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [15] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p0->>p1: [16] 0.000 s TCP 55492 → 4444 [PSH, ACK]
  p1-->>p0: [19] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [21] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [23] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [25] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [27] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [29] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [31] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [33] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p1-->>p0: [34] 0.001 s TCP 4444 → 55492 [PSH, ACK]
  p0->>p1: [40] 0.511 s TCP 55508 → 4444 [SYN]
  p0->>p1: [43] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [45] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [47] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [49] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [51] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [53] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [54] 0.511 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [55] 0.512 s TCP 55508 → 4444 [PSH, ACK]
  p0->>p1: [57] 0.512 s TCP 55508 → 4444 [PSH, ACK]
  p1-->>p0: [60] 0.512 s TCP 4444 → 55508 [PSH, ACK]
  p1-->>p0: [62] 0.512 s TCP 4444 → 55508 [PSH, ACK]
  Note over p0,p1: 172 more frame(s) not drawn, 115 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [39, 41, 16, 16, 26, 26, 14, 14, 7, 2, 0, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 191
  "HTTP" : 8
  "TELNET" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:202 bytes:712949
  ip                                     frames:202 bytes:712949
    tcp                                  frames:202 bytes:712949
      data                               frames:46 bytes:468714
      http                               frames:8 bytes:62891
        data                             frames:3 bytes:56870
          tcp.segments                   frames:3 bytes:56870
        media                            frames:1 bytes:5351
          tcp.segments                   frames:1 bytes:5351
      telnet                             frames:3 bytes:372
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                99 472 kB        103 240 kB        202 712 kB        0.000000000         6.0263
```

Packets (first 40 of 202) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 55492 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809426710 TSecr=0 WS=128
    2   0.000015   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 55492 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125763349 TSecr=2809426710 WS=128
    3   0.000027   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809426710 TSecr=4125763349
    4   0.000075   172.22.0.2 → 172.22.0.1   TCP 7306 55492 → 4444 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=7240 TSval=2809426710 TSecr=4125763349
    5   0.000080   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=7241 Win=78592 Len=0 TSval=4125763349 TSecr=2809426710
    6   0.000092   172.22.0.2 → 172.22.0.1   TCP 7306 55492 → 4444 [PSH, ACK] Seq=7241 Ack=1 Win=64256 Len=7240 TSval=2809426710 TSecr=4125763349
    7   0.000095   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=14481 Win=93056 Len=0 TSval=4125763349 TSecr=2809426710
    8   0.000109   172.22.0.2 → 172.22.0.1   TCP 14546 55492 → 4444 [PSH, ACK] Seq=14481 Ack=1 Win=64256 Len=14480 TSval=2809426710 TSecr=4125763349
    9   0.000112   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=28961 Win=88576 Len=0 TSval=4125763349 TSecr=2809426710
   10   0.000117   172.22.0.2 → 172.22.0.1   TCP 14546 55492 → 4444 [PSH, ACK] Seq=28961 Ack=1 Win=64256 Len=14480 TSval=2809426710 TSecr=4125763349
   11   0.000120   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=43441 Win=75776 Len=0 TSval=4125763349 TSecr=2809426710
   12   0.000124   172.22.0.2 → 172.22.0.1   TCP 2962 55492 → 4444 [PSH, ACK] Seq=43441 Ack=1 Win=64256 Len=2896 TSval=2809426710 TSecr=4125763349
   13   0.000126   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=46337 Win=73216 Len=0 TSval=4125763349 TSecr=2809426710
   14   0.000133   172.22.0.2 → 172.22.0.1   TCP 29026 55492 → 4444 [PSH, ACK] Seq=46337 Ack=1 Win=64256 Len=28960 TSval=2809426710 TSecr=4125763349
   15   0.000136   172.22.0.2 → 172.22.0.1   TCP 2962 55492 → 4444 [PSH, ACK] Seq=75297 Ack=1 Win=64256 Len=2896 TSval=2809426710 TSecr=4125763349
   16   0.000142   172.22.0.2 → 172.22.0.1   TCP 19671 55492 → 4444 [PSH, ACK] Seq=78193 Ack=1 Win=64256 Len=19605 TSval=2809426710 TSecr=4125763349
   17   0.000492   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=1 Ack=97798 Win=27648 Len=0 TSval=4125763350 TSecr=2809426710
   18   0.000626   172.22.0.1 → 172.22.0.2   TCP 66 [TCP Window Update] 4444 → 55492 [ACK] Seq=1 Ack=97798 Win=93056 Len=0 TSval=4125763350 TSecr=2809426710
   19   0.000755   172.22.0.1 → 172.22.0.2   TCP 70 4444 → 55492 [PSH, ACK] Seq=1 Ack=97798 Win=93056 Len=4 TSval=4125763350 TSecr=2809426710
   20   0.000771   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=5 Win=64256 Len=0 TSval=2809426711 TSecr=4125763350
   21   0.000786   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55492 [PSH, ACK] Seq=5 Ack=97798 Win=93056 Len=7240 TSval=4125763350 TSecr=2809426711
   22   0.000796   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=7245 Win=78592 Len=0 TSval=2809426711 TSecr=4125763350
   23   0.000807   172.22.0.1 → 172.22.0.2   TCP 7306 4444 → 55492 [PSH, ACK] Seq=7245 Ack=97798 Win=93056 Len=7240 TSval=4125763350 TSecr=2809426711
   24   0.000815   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=14485 Win=93056 Len=0 TSval=2809426711 TSecr=4125763350
   25   0.000832   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55492 [PSH, ACK] Seq=14485 Ack=97798 Win=93056 Len=14480 TSval=4125763350 TSecr=2809426711
   26   0.000842   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=28965 Win=89344 Len=0 TSval=2809426711 TSecr=4125763350
   27   0.000845   172.22.0.1 → 172.22.0.2   TCP 14546 4444 → 55492 [PSH, ACK] Seq=28965 Ack=97798 Win=93056 Len=14480 TSval=4125763350 TSecr=2809426711
   28   0.000854   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=43445 Win=102144 Len=0 TSval=2809426711 TSecr=4125763350
   29   0.000860   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55492 [PSH, ACK] Seq=43445 Ack=97798 Win=93056 Len=2896 TSval=4125763350 TSecr=2809426711
   30   0.000870   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=46341 Win=107904 Len=0 TSval=2809426711 TSecr=4125763350
   31   0.000873   172.22.0.1 → 172.22.0.2   TCP 29026 4444 → 55492 [PSH, ACK] Seq=46341 Ack=97798 Win=93056 Len=28960 TSval=4125763350 TSecr=2809426711
   32   0.000885   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=75301 Win=89344 Len=0 TSval=2809426711 TSecr=4125763350
   33   0.000888   172.22.0.1 → 172.22.0.2   TCP 2962 4444 → 55492 [PSH, ACK] Seq=75301 Ack=97798 Win=93056 Len=2896 TSval=4125763350 TSecr=2809426711
   34   0.000892   172.22.0.1 → 172.22.0.2   TCP 19666 4444 → 55492 [PSH, ACK] Seq=78197 Ack=97798 Win=93056 Len=19600 TSval=4125763350 TSecr=2809426711
   35   0.000902   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=97797 Win=152960 Len=0 TSval=2809426711 TSecr=4125763350
   36   0.000904   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [ACK] Seq=97798 Ack=78197 Win=113792 Len=0 TSval=2809426711 TSecr=4125763350
   37   0.000920   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [FIN, ACK] Seq=97797 Ack=97798 Win=93056 Len=0 TSval=4125763350 TSecr=2809426711
   38   0.000978   172.22.0.2 → 172.22.0.1   TCP 66 55492 → 4444 [FIN, ACK] Seq=97798 Ack=97798 Win=152960 Len=0 TSval=2809426711 TSecr=4125763350
   39   0.000986   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 55492 [ACK] Seq=97798 Ack=97799 Win=93056 Len=0 TSval=4125763350 TSecr=2809426711
   40   0.511232   172.22.0.2 → 172.22.0.1   TCP 74 55508 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809427221 TSecr=0 WS=128
… 162 more
```

</details>

## Mechanism: Metasploit staged reverse_tcp: Meterpreter stage transfer, TLV session, Windows command shell

**Who is who:** the compromised host is the `generator` service (host_emu.py: it behaves on the wire like the Metasploit stager, reads what it is sent and executes nothing); the attacker's handler is the `victim` service (real msfconsole 6.5.13 multi/handler, or the Metasploit 4.15 emulator msf4_emu.py, or the benign file server). The compromised host opens the connection, so roles are reversed against the usual client/server picture. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant H as Compromised host (generator, stager emulator)
  participant M as Attacker handler (victim, msfconsole)
  H->>M: TCP connect (reverse_tcp)
  M-->>H: 4-byte stage length (little-endian: Windows, big-endian: Python)
  M-->>H: stage: metsrv DLL with MZ bootstrap / Python Meterpreter
  Note over H: a real victim runs the stage, the emulator only reads it
  M-->>H: XOR-obfuscated TLV requests (core_machine_id, core_loadlib stdapi, ...)
  H-->>M: TLV answers (attack-msf4 only)
```

A staged payload is a small stager that connects back and runs whatever the handler sends. For Windows the handler sends the stage length, then the metsrv DLL whose DOS header is overwritten with a bootstrap that calls the DLL's reflective loader (x86: MZ = dec ebp; pop edx; then call $+5; x64: MZ = pop r10; push r10; push rbp; mov rbp,rsp). For Python it sends a big-endian length and the Python Meterpreter (raw source in Metasploit 4.x, base64 zlib in 6.x) which the stager passes to exec(). Then both sides exchange TLV packets, each prefixed by a random XOR key that scrambles the rest.

What a detector keys on: the bootstrap bytes at the start of the stage (a real executable continues MZ with 90 00), the length-then-code framing of the Python stage, and the fixed structure of de-XORed TLV headers (packet type, length, TLV meta types). A cmd.exe shell over TCP starts with its version banner.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as File server (victim)
  loop t32.exe, t64.exe, an ELF, decoder.py
    C->>S: :4444 byte order, 4-byte length, file
    S-->>C: 4-byte length, the same file (MZ 90 00 ... for the executables)
  end
  C->>S: HTTP GET each file on :8080
  S-->>C: telnet :23 banner, then "Microsoft Windows [Version ...]" from port 23
```

The same length-then-data framing with real executables and Python source, HTTP downloads, and the only legitimate sender of the cmd.exe banner (a telnet server on port 23). Rules 288-291 stay silent.

### References

- [T1204.002 User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) — the victim runs the payload
- [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) — the stage transfer
- [T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) — Meterpreter TLV over raw TCP
- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/) — handler ports
- [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/), [T1059.006 Python](https://attack.mitre.org/techniques/T1059/006/)
- [stager.rb 4.15.0](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/stager.rb), [windows.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows.rb), [meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/meterpreter_loader.rb), [x64 meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/x64/meterpreter_loader.rb), [python/reverse_tcp.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/reverse_tcp.rb), [packet.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/rex/post/meterpreter/packet.rb)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 4444 && tcp.payload[0:2] == 4d:5a", "min": 2, "claim": "real executables (MZ) through the echo service"},
  {"filter": "http.response.code == 200", "min": 4, "claim": "files fetched over HTTP"},
  {"filter": "tcp.srcport == 23 && tcp.payload contains \"Microsoft Windows [Version\"", "min": 1, "claim": "telnet server sends the cmd banner"},
  {"filter": "tcp.payload[0:7] == 4d:5a:e8:00:00:00:00", "max": 0, "claim": "no Meterpreter bootstrap"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 202 frames (1..30000)
- PASS 'tcp.port == 4444 && tcp.payload[0:2] == 4d:5a' matches 2 frame(s), expected 2..∞ [claim: real executables (MZ) through the echo service]
- PASS 'http.response.code == 200' matches 4 frame(s), expected 4..∞ [claim: files fetched over HTTP]
- PASS 'tcp.srcport == 23 && tcp.payload contains "Microsoft Windows [Version"' matches 1 frame(s), expected 1..∞ [claim: telnet server sends the cmd banner]
- PASS 'tcp.payload[0:7] == 4d:5a:e8:00:00:00:00' matches 0 frame(s), expected 0..0 [claim: no Meterpreter bootstrap]
- PASS 'tcp' matches 202 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the stage and session bytes come from the real Metasploit handler (attack, attack-shell) and its own payload files; the framing needs real TCP segmentation
- **Server/client:** metasploitframework/metasploit-framework@sha256:c8fdedcdbfa6 (Metasploit 6.5.13, metasploit-payloads 2.0.257) as the attacker's handler (the lab's victim service); python:3.12-slim@sha256:5e2bdb1b0d54 running host_emu.py as the compromised host (the lab's generator)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/host_emu.py benign` |
| victim | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | `sh /lab/handler.sh` |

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
| [`benign_server.py`](../benign_server.py) | `90d58f9fe44e8673…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `f6d7f4d58160408b…` | same |
| [`handler.sh`](../handler.sh) | `282db9cd7690d644…` | same |
| [`host_emu.py`](../host_emu.py) | `a38124e5e63d7708…` | same |
| [`msf4_emu.py`](../msf4_emu.py) | `05480432666aecc4…` | same |

Generator output (last 10 lines of [`benign.generator.log`](benign.generator.log)):

```text
echo /usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/t32.exe 97792 97792
echo /usr/local/lib/python3.12/site-packages/pip/_vendor/distlib/t64.exe 108032 108032
echo /usr/local/bin/python3.12 14472 14472
echo /usr/local/lib/python3.12/json/decoder.py 12525 12525
http t32.exe 97893
http t64.exe 108134
http python3.12 14573
http decoder.py 12615
telnet b'Welcome to Microsoft Telnet Service \r\n\r\n'
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`288.meterpreter_session`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
