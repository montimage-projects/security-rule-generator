# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:01Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Real msfconsole 6.5.13: x86 stage (4-byte length, then MZ + call $+5 bootstrap) on 443, x64 stage (MZARUH) on 4444, Python stage (4-byte big-endian length, base64 zlib) on 8001, each followed by the handler's first XOR-obfuscated session request; rules 288 (x86, x64), 289 (Python), 290 (session packets) fire.

| | |
|---|---|
| Mission | Metasploit Meterpreter staging and session traffic over raw TCP (Windows x86/x64 and Python stages, TLV session packets, a cmd.exe reverse shell), and benign length-prefixed and HTTP transfers of real executables, for MMT rules 288-291 |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1095](https://attack.mitre.org/techniques/T1095/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1059.006](https://attack.mitre.org/techniques/T1059/006/) |
| Lab | `288.meterpreter_session` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:04:55Z |
| Frames | 97 (ether, pcap) |
| Duration | 32.332567 seconds (first packet 2026-12-03 10:04:09.385977 UTC) |
| Size | 513582 bytes |
| SHA-256 | `a34bc8668df24aeaab6c67f0f65df269ae73560f050b85c05df19c0880b1fdce` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) attacks **Victim `172.22.0.1`** (lab service `victim`, `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9"]
  end
  n1 -- "50 frames" --> n0
  n0 -- "47 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `aa:09:af:a0:5e:87` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 47 | 50 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `96:a0:30:7f:de:51` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 50 | 47 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 97 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 48842 → 443 [SYN]
  p1-->>p0: [4] 0.132 s TCP
  p1-->>p0: [6] 0.133 s SSL Continuation Data
  p1-->>p0: [8] 0.133 s SSL Continuation Data
  p1-->>p0: [9] 0.133 s SSL Continuation Data
  p1-->>p0: [11] 0.133 s SSL Continuation Data
  p1-->>p0: [14] 0.133 s TCP
  p1-->>p0: [16] 0.133 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [18] 0.133 s SSLv2 Encrypted Data
  p1-->>p0: [20] 0.133 s SSLv2 Encrypted Data
  p1-->>p0: [22] 0.133 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [24] 0.133 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [26] 0.133 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [28] 0.133 s SSLv2 Encrypted Data
  p1-->>p0: [30] 0.200 s TCP
  p0->>p1: [33] 10.210 s TCP 50976 → 4444 [SYN]
  p1-->>p0: [37] 10.290 s TCP 443 → 48842 [PSH, ACK]
  p0->>p1: [38] 10.290 s TCP 48842 → 443 [RST]
  p1-->>p0: [39] 10.332 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [41] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [43] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [45] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [47] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [49] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [51] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [53] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [55] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [57] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [59] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  p1-->>p0: [61] 10.333 s TCP 4444 → 50976 [PSH, ACK]
  Note over p0,p1: 67 more frame(s) not drawn, 50 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32"]
  y-axis "frames"
  bar [31, 0, 0, 0, 0, 37, 0, 0, 0, 0, 21, 0, 0, 0, 0, 7, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 86
  "SSLv2" : 7
  "SSL" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:97 bytes:512006
  ip                                     frames:97 bytes:512006
    tcp                                  frames:97 bytes:512006
      tls                                frames:14 bytes:208345
        tcp.segments                     frames:8 bytes:182030
          tls                            frames:6 bytes:164236
          data                           frames:1 bytes:10488
      data                               frames:24 bytes:299403
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                50 508 kB         47 3102 bytes      97 512 kB        0.000000000        32.3326
```

Packets (first 40 of 97) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 48842 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809294784 TSecr=0 WS=128
    2   0.000021   172.22.0.1 → 172.22.0.2   TCP 74 443 → 48842 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125631423 TSecr=2809294784 WS=128
    3   0.000041   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809294784 TSecr=4125631423
    4   0.132353   172.22.0.1 → 172.22.0.2   TCP 70 [TCP segment of a reassembled PDU]
    5   0.132387   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=5 Win=64256 Len=0 TSval=2809294916 TSecr=4125631555
    6   0.132939   172.22.0.1 → 172.22.0.2   SSL 7306 Continuation Data
    7   0.132952   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=7245 Win=78592 Len=0 TSval=2809294917 TSecr=4125631556
    8   0.132959   172.22.0.1 → 172.22.0.2   SSL 7306 Continuation Data
    9   0.132964   172.22.0.1 → 172.22.0.2   SSL 10202 Continuation Data
   10   0.132978   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=24621 Win=98688 Len=0 TSval=2809294917 TSecr=4125631556
   11   0.132980   172.22.0.1 → 172.22.0.2   SSL 4410 Continuation Data
   12   0.132981   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=14485 Win=93056 Len=0 TSval=2809294917 TSecr=4125631556
   13   0.132983   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=28965 Win=94464 Len=0 TSval=2809294917 TSecr=4125631556
   14   0.132986   172.22.0.1 → 172.22.0.2   TCP 3874 [TCP segment of a reassembled PDU]
   15   0.132989   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=32773 Win=90752 Len=0 TSval=2809294917 TSecr=4125631556
   16   0.133015   172.22.0.1 → 172.22.0.2   SSLv2 21786 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   17   0.133021   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=54493 Win=95744 Len=0 TSval=2809294917 TSecr=4125631556
   18   0.133023   172.22.0.1 → 172.22.0.2   SSLv2 11114 Encrypted Data
   19   0.133026   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=65541 Win=85120 Len=0 TSval=2809294917 TSecr=4125631556
   20   0.133053   172.22.0.1 → 172.22.0.2   SSLv2 32834 Encrypted Data
   21   0.133060   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=98309 Win=86016 Len=0 TSval=2809294917 TSecr=4125631556
   22   0.133085   172.22.0.1 → 172.22.0.2   SSLv2 32834 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   23   0.133092   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=131077 Win=86016 Len=0 TSval=2809294917 TSecr=4125631556
   24   0.133117   172.22.0.1 → 172.22.0.2   SSLv2 32834 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   25   0.133123   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=163845 Win=86016 Len=0 TSval=2809294917 TSecr=4125631556
   26   0.133142   172.22.0.1 → 172.22.0.2   SSLv2 32834 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   27   0.133148   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=196613 Win=164224 Len=0 TSval=2809294917 TSecr=4125631556
   28   0.133154   172.22.0.1 → 172.22.0.2   SSLv2 10488 Encrypted Data
   29   0.133158   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=207035 Win=185088 Len=0 TSval=2809294917 TSecr=4125631556
   30   0.200228   172.22.0.1 → 172.22.0.2   TCP 453 [TCP segment of a reassembled PDU]
   31   0.200256   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [ACK] Seq=1 Ack=207422 Win=188032 Len=0 TSval=2809294984 TSecr=4125631623
   32  10.209575   172.22.0.2 → 172.22.0.1   TCP 66 48842 → 443 [FIN, ACK] Seq=1 Ack=207422 Win=188032 Len=0 TSval=2809304994 TSecr=4125631623
   33  10.210128   172.22.0.2 → 172.22.0.1   TCP 74 50976 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809304994 TSecr=0 WS=128
   34  10.210147   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 50976 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125641633 TSecr=2809304994 WS=128
   35  10.210164   172.22.0.2 → 172.22.0.1   TCP 66 50976 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809304994 TSecr=4125641633
   36  10.210446   172.22.0.1 → 172.22.0.2   TCP 66 443 → 48842 [ACK] Seq=207422 Ack=2 Win=65280 Len=0 TSval=4125641634 TSecr=2809304994
   37  10.289579   172.22.0.1 → 172.22.0.2   TCP 151 443 → 48842 [PSH, ACK] Seq=207422 Ack=2 Win=65280 Len=85 TSval=4125641713 TSecr=2809304994 [TCP segment of a reassembled PDU]
   38  10.289617   172.22.0.2 → 172.22.0.1   TCP 54 48842 → 443 [RST] Seq=2 Win=0 Len=0
   39  10.331988   172.22.0.1 → 172.22.0.2   TCP 70 4444 → 50976 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=4 TSval=4125641755 TSecr=2809304994
   40  10.332017   172.22.0.2 → 172.22.0.1   TCP 66 50976 → 4444 [ACK] Seq=1 Ack=5 Win=64256 Len=0 TSval=2809305116 TSecr=4125641755
… 57 more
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
  participant H as Compromised host (generator)
  participant M as msfconsole 6.5.13 (victim)
  H->>M: connect :443 (windows/meterpreter/reverse_tcp)
  M-->>H: length, 207 KB stage 4D 5A E8 00 00 00 00 5B 52 45 55 89 E5 ...
  M-->>H: XOR TLV request (387 bytes)
  H->>M: connect :4444 (windows/x64/meterpreter/reverse_tcp)
  M-->>H: length, 262 KB stage 4D 5A 41 52 55 48 89 E5 ...
  M-->>H: XOR TLV request
  H->>M: connect :8001 (python/meterpreter/reverse_tcp)
  M-->>H: big-endian length, 34 KB stage "eNrs..." (base64 zlib), XOR TLV request
```

Rules 288 (twice), 289 and 290 (once per connection) fire. The host never answers the requests, so the handler drops each session after a timeout.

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
  {"filter": "tcp.srcport == 443 && tcp.len == 4", "min": 1, "claim": "windows x86 stager reads a 4-byte stage length (Windows payload handle_intermediate_stage)"},
  {"filter": "tcp.srcport == 443 && tcp.payload[0:2] == 4d:5a", "min": 1, "claim": "x86 stage starts with the patched DOS header MZ"},
  {"filter": "tcp.srcport == 4444 && tcp.len == 4", "min": 1, "claim": "windows x64 stage length"},
  {"filter": "tcp.srcport == 4444 && tcp.payload[0:2] == 4d:5a", "min": 1, "claim": "x64 stage starts with MZ"},
  {"filter": "tcp.srcport == 8001 && tcp.len == 4", "min": 1, "claim": "python stager reads a 4-byte big-endian length"},
  {"filter": "tcp.srcport == 8001 && tcp.len > 1000", "min": 1, "claim": "python stage bytes"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 97 frames (1..30000)
- PASS 'tcp.srcport == 443 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: windows x86 stager reads a 4-byte stage length (Windows payload handle_intermediate_stage)]
- PASS 'tcp.srcport == 443 && tcp.payload[0:2] == 4d:5a' matches 1 frame(s), expected 1..∞ [claim: x86 stage starts with the patched DOS header MZ]
- PASS 'tcp.srcport == 4444 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: windows x64 stage length]
- PASS 'tcp.srcport == 4444 && tcp.payload[0:2] == 4d:5a' matches 1 frame(s), expected 1..∞ [claim: x64 stage starts with MZ]
- PASS 'tcp.srcport == 8001 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: python stager reads a 4-byte big-endian length]
- PASS 'tcp.srcport == 8001 && tcp.len > 1000' matches 5 frame(s), expected 1..∞ [claim: python stage bytes]
- PASS 'tcp' matches 97 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the stage and session bytes come from the real Metasploit handler (attack, attack-shell) and its own payload files; the framing needs real TCP segmentation
- **Server/client:** metasploitframework/metasploit-framework@sha256:c8fdedcdbfa6 (Metasploit 6.5.13, metasploit-payloads 2.0.257) as the attacker's handler (the lab's victim service); python:3.12-slim@sha256:5e2bdb1b0d54 running host_emu.py as the compromised host (the lab's generator)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/host_emu.py attack` |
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

Generator output (last 7 lines of [`attack.generator.log`](attack.generator.log)):

```text
port 443 stage 207030 bytes, got 207030 head 4d5ae8000000005b52455589e581c3a8
port 443 session bytes 387 93c6e63e93c6e63e93c6e63e93c6e63e93c6e63e93c6e63e93c6e75593c6e63e
port 4444 stage 262327 bytes, got 262327 head 4d5a4152554889e54883ec204883e4f0
port 4444 session bytes 387 2307836d2307836d2307836d2307836d2307836d2307836d230782062307836d
port 8001 stage 34540 bytes, got 34540 head 654e72737666312b386a69534d50702f
port 8001 session bytes 387 bee59f4cbee59f4cbee59f4cbee59f4cbee59f4cbee59f4cbee59e27bee59f4c
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`288.meterpreter_session`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
