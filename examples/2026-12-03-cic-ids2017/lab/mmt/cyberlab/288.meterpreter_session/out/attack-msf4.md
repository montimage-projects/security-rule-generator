# attack-msf4.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:01Z; regenerate with: cyberlab doc <lab> attack-msf4.pcap -->

Metasploit 4.15 framing (emulator): x86 stage on 443 and raw meterpreter.py stage on 8001, then six requests each (core_machine_id, core_enumextcmd, core_loadlib with a 400 KB stdapi DLL, stdapi_sys_config_getuid, sysinfo, getwd) and the client's answers; rules 288, 289, 290 fire.

| | |
|---|---|
| Mission | Metasploit Meterpreter staging and session traffic over raw TCP (Windows x86/x64 and Python stages, TLV session packets, a cmd.exe reverse shell), and benign length-prefixed and HTTP transfers of real executables, for MMT rules 288-291 |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1095](https://attack.mitre.org/techniques/T1095/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1059.006](https://attack.mitre.org/techniques/T1059/006/) |
| Lab | `288.meterpreter_session` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:05:25Z |
| Frames | 120 (ether, pcap) |
| Duration | 6.687415 seconds (first packet 2026-12-03 10:05:03.751015 UTC) |
| Size | 730575 bytes |
| SHA-256 | `e13c2eb148a99d539c1432e2bcf9e71608cdaab5b23ac88f652d45b012fcd16e` |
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
  n1 -- "66 frames" --> n0
  n0 -- "54 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `32:27:66:07:6d:3d` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 54 | 66 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `de:32:00:98:e8:24` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 66 | 54 | Docker, while the lab ran |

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

30 of 120 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 59402 → 443 [SYN]
  p1-->>p0: [4] 0.010 s TCP
  p1-->>p0: [6] 0.010 s SSL Continuation Data
  p1-->>p0: [8] 0.010 s SSL Continuation Data
  p1-->>p0: [10] 0.010 s SSL Continuation Data
  p1-->>p0: [12] 0.010 s SSLv2 Encrypted Data
  p1-->>p0: [14] 0.010 s TCP 443 → 59402 [PSH, ACK]
  p1-->>p0: [16] 0.010 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [17] 0.010 s TCP 443 → 59402 [PSH, ACK]
  p1-->>p0: [18] 0.010 s TCP 443 → 59402 [PSH, ACK]
  p1-->>p0: [20] 0.010 s SSLv2 Encrypted Data
  p1-->>p0: [22] 0.010 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [24] 0.010 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [26] 0.010 s SSLv2 Encrypted Data
  p1-->>p0: [28] 1.533 s TCP
  p0->>p1: [30] 1.533 s TCP
  p1-->>p0: [32] 1.833 s TCP 443 → 59402 [PSH, ACK]
  p0->>p1: [33] 1.833 s TCP 59402 → 443 [PSH, ACK]
  p1-->>p0: [35] 2.134 s TCP 443 → 59402 [PSH, ACK]
  p1-->>p0: [37] 2.134 s SSLv2 Encrypted Data
  p1-->>p0: [39] 2.134 s SSLv2 Encrypted Data, Encrypted Data
  p1-->>p0: [41] 2.134 s SSLv2 Encrypted Data, Encrypted Data
  p1-->>p0: [43] 2.134 s SSLv2 Encrypted Data, Encrypted Data
  p1-->>p0: [45] 2.134 s TCP 443 → 59402 [PSH, ACK]
  p1-->>p0: [47] 2.134 s SSLv2 Encrypted Data
  p1-->>p0: [49] 2.134 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [51] 2.134 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [53] 2.134 s SSLv2 Encrypted Data
  p1-->>p0: [55] 2.135 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data, En…
  p1-->>p0: [57] 2.135 s SSLv2 Encrypted Data, Encrypted Data, Encrypted Data
  Note over p0,p1: 90 more frame(s) not drawn, 58 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5"]
  y-axis "frames"
  bar [27, 0, 0, 7, 33, 3, 26, 0, 0, 4, 8, 3, 6, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 100
  "SSLv2" : 17
  "SSL" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:120 bytes:728631
  ip                                     frames:120 bytes:728631
    tcp                                  frames:120 bytes:728631
      tls                                frames:23 bytes:571608
        tcp.segments                     frames:17 bytes:534842
          tls                            frames:15 bytes:519374
          data                           frames:1 bytes:8162
      data                               frames:22 bytes:105046
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                66 723 kB         54 4680 bytes     120 728 kB        0.000000000         6.6874
```

Packets (first 40 of 120) (`tshark -n -r attack-msf4.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 59402 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809349149 TSecr=0 WS=128
    2   0.000015   172.22.0.1 → 172.22.0.2   TCP 74 443 → 59402 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125685788 TSecr=2809349149 WS=128
    3   0.000025   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809349149 TSecr=4125685788
    4   0.009546   172.22.0.1 → 172.22.0.2   TCP 70 [TCP segment of a reassembled PDU]
    5   0.009565   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=5 Win=64256 Len=0 TSval=2809349159 TSecr=4125685798
    6   0.009575   172.22.0.1 → 172.22.0.2   SSL 7306 Continuation Data
    7   0.009580   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=7245 Win=78592 Len=0 TSval=2809349159 TSecr=4125685798
    8   0.009585   172.22.0.1 → 172.22.0.2   SSL 7306 Continuation Data
    9   0.009600   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=14485 Win=93056 Len=0 TSval=2809349159 TSecr=4125685798
   10   0.009613   172.22.0.1 → 172.22.0.2   SSL 14546 Continuation Data
   11   0.009616   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=28965 Win=89344 Len=0 TSval=2809349159 TSecr=4125685798
   12   0.009618   172.22.0.1 → 172.22.0.2   SSLv2 14546 Encrypted Data
   13   0.009622   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=43445 Win=76544 Len=0 TSval=2809349159 TSecr=4125685798
   14   0.009625   172.22.0.1 → 172.22.0.2   TCP 2962 443 → 59402 [PSH, ACK] Seq=43445 Ack=1 Win=65280 Len=2896 TSval=4125685798 TSecr=2809349159 [TCP segment of a reassembled PDU]
   15   0.009627   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=46341 Win=73984 Len=0 TSval=2809349159 TSecr=4125685798
   16   0.009629   172.22.0.1 → 172.22.0.2   SSLv2 29026 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   17   0.009633   172.22.0.1 → 172.22.0.2   TCP 2962 443 → 59402 [PSH, ACK] Seq=75301 Ack=1 Win=65280 Len=2896 TSval=4125685798 TSecr=2809349159 [TCP segment of a reassembled PDU]
   18   0.009635   172.22.0.1 → 172.22.0.2   TCP 23234 443 → 59402 [PSH, ACK] Seq=78197 Ack=1 Win=65280 Len=23168 TSval=4125685798 TSecr=2809349159 [TCP segment of a reassembled PDU]
   19   0.009645   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=78197 Win=86016 Len=0 TSval=2809349159 TSecr=4125685798
   20   0.009648   172.22.0.1 → 172.22.0.2   SSLv2 5858 Encrypted Data
   21   0.009658   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=107157 Win=93056 Len=0 TSval=2809349159 TSecr=4125685798
   22   0.009660   172.22.0.1 → 172.22.0.2   SSLv2 46402 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   23   0.009667   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=153493 Win=185728 Len=0 TSval=2809349159 TSecr=4125685798
   24   0.009670   172.22.0.1 → 172.22.0.2   SSLv2 46402 Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data, Encrypted Data
   25   0.009676   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=199829 Win=278400 Len=0 TSval=2809349159 TSecr=4125685798
   26   0.009677   172.22.0.1 → 172.22.0.2   SSLv2 8162 Encrypted Data
   27   0.009684   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=207925 Win=294656 Len=0 TSval=2809349159 TSecr=4125685798
   28   1.532679   172.22.0.1 → 172.22.0.2   TCP 143 [TCP segment of a reassembled PDU]
   29   1.532715   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=1 Ack=208002 Win=294656 Len=0 TSval=2809350682 TSecr=4125687321
   30   1.532933   172.22.0.2 → 172.22.0.1   TCP 155 [TCP segment of a reassembled PDU]
   31   1.532941   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59402 [ACK] Seq=208002 Ack=90 Win=65280 Len=0 TSval=4125687321 TSecr=2809350682
   32   1.833074   172.22.0.1 → 172.22.0.2   TCP 158 443 → 59402 [PSH, ACK] Seq=208002 Ack=90 Win=65280 Len=92 TSval=4125687621 TSecr=2809350682 [TCP segment of a reassembled PDU]
   33   1.833327   172.22.0.2 → 172.22.0.1   TCP 155 59402 → 443 [PSH, ACK] Seq=90 Ack=208094 Win=294656 Len=89 TSval=2809350982 TSecr=4125687621 [TCP segment of a reassembled PDU]
   34   1.833341   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59402 [ACK] Seq=208094 Ack=179 Win=65280 Len=0 TSval=4125687621 TSecr=2809350982
   35   2.133785   172.22.0.1 → 172.22.0.2   TCP 7306 443 → 59402 [PSH, ACK] Seq=208094 Ack=179 Win=65280 Len=7240 TSval=4125687922 TSecr=2809350982 [TCP segment of a reassembled PDU]
   36   2.133869   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=179 Ack=215334 Win=309120 Len=0 TSval=2809351283 TSecr=4125687922
   37   2.133909   172.22.0.1 → 172.22.0.2   SSLv2 7306 Encrypted Data
   38   2.133933   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=179 Ack=222574 Win=323584 Len=0 TSval=2809351283 TSecr=4125687922
   39   2.134062   172.22.0.1 → 172.22.0.2   SSLv2 14546 Encrypted Data, Encrypted Data
   40   2.134090   172.22.0.2 → 172.22.0.1   TCP 66 59402 → 443 [ACK] Seq=179 Ack=237054 Win=352512 Len=0 TSval=2809351283 TSecr=4125687922
… 80 more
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
  participant E as Metasploit 4.15 emulator (victim)
  H->>E: connect :443
  E-->>H: [len].pack('V'), stage MZ + 4.15 x86 bootstrap + config
  loop 6 requests
    E-->>H: XOR key (N) + TLV request (key bytes reversed, as packet.rb to_r)
    H-->>E: XOR key + TLV response
  end
  H->>E: connect :8001
  E-->>H: [len].pack('N'), raw meterpreter.py, 6 requests and answers
```

The 2017 wire format, emulated from the 4.15.0 source with this image's DLLs and meterpreter.py (newer than 2017). Rules 288, 289 and 290 fire.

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
  {"filter": "tcp.srcport == 443 && tcp.len == 4", "min": 1, "claim": "4.15 stage length [len].pack('V')"},
  {"filter": "tcp.srcport == 443 && tcp.payload[0:7] == 4d:5a:e8:00:00:00:00", "min": 1, "claim": "4.15 x86 bootstrap: MZ, call $+5"},
  {"filter": "tcp.dstport == 443 && tcp.len >= 12", "min": 3, "claim": "client answers session requests"},
  {"filter": "tcp.srcport == 8001 && tcp.len == 4", "min": 1, "claim": "python stage length [len].pack('N')"},
  {"filter": "tcp.srcport == 8001 && tcp.payload contains \"meterpreter\"", "min": 1, "claim": "python meterpreter source"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 120 frames (1..30000)
- PASS 'tcp.srcport == 443 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: 4.15 stage length [len].pack('V')]
- PASS 'tcp.srcport == 443 && tcp.payload[0:7] == 4d:5a:e8:00:00:00:00' matches 1 frame(s), expected 1..∞ [claim: 4.15 x86 bootstrap: MZ, call $+5]
- PASS 'tcp.dstport == 443 && tcp.len >= 12' matches 6 frame(s), expected 3..∞ [claim: client answers session requests]
- PASS 'tcp.srcport == 8001 && tcp.len == 4' matches 1 frame(s), expected 1..∞ [claim: python stage length [len].pack('N')]
- PASS 'tcp.srcport == 8001 && tcp.payload contains "meterpreter"' matches 1 frame(s), expected 1..∞ [claim: python meterpreter source]
- PASS 'tcp' matches 120 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-msf4"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-msf4.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/attack-msf4.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the stage and session bytes come from the real Metasploit handler (attack, attack-shell) and its own payload files; the framing needs real TCP segmentation
- **Server/client:** metasploitframework/metasploit-framework@sha256:c8fdedcdbfa6 (Metasploit 6.5.13, metasploit-payloads 2.0.257) as the attacker's handler (the lab's victim service); python:3.12-slim@sha256:5e2bdb1b0d54 running host_emu.py as the compromised host (the lab's generator)
- **Command:** `cyberlab run <lab> attack-msf4`
- **Environment:** `MODE=attack-msf4`, `PCAP=attack-msf4`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-msf4.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/host_emu.py attack-msf4` |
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

Generator output (last 3 lines of [`attack-msf4.generator.log`](attack-msf4.generator.log)):

```text
port 443 stage 207920 bytes, got 207920 head 4d5ae8000000005b52455589e581c335
port 8001 stage 94910 bytes, got 94910 head 23212f7573722f62696e2f707974686f
done attack-msf4
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`288.meterpreter_session`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-msf4` with the copy as `<lab-dir>`. It regenerates `out/attack-msf4.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
