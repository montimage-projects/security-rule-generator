# attack-shell.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:01Z; regenerate with: cyberlab doc <lab> attack-shell.pcap -->

Real msfconsole windows/shell_reverse_tcp handler on 4445, the victim side sends "Microsoft Windows [Version 6.0.6002]" and its prompt; rule 291 fires.

| | |
|---|---|
| Mission | Metasploit Meterpreter staging and session traffic over raw TCP (Windows x86/x64 and Python stages, TLV session packets, a cmd.exe reverse shell), and benign length-prefixed and HTTP transfers of real executables, for MMT rules 288-291 |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1105](https://attack.mitre.org/techniques/T1105/), [T1095](https://attack.mitre.org/techniques/T1095/), [T1571](https://attack.mitre.org/techniques/T1571/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1059.006](https://attack.mitre.org/techniques/T1059/006/) |
| Lab | `288.meterpreter_session` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:06:13Z |
| Frames | 10 (ether, pcap) |
| Duration | 5.000479 seconds (first packet 2026-12-03 10:05:53.307115 UTC) |
| Size | 1034 bytes |
| SHA-256 | `5ac13d008f5e9eed293f2fcf60e3841412de1ae5bd1b2ba8baed587cc6c56513` |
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
  n0 -- "6 frames" --> n1
  n1 -- "4 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `ee:a1:62:8e:59:1a` | `generator` (`python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`) | 6 | 4 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `3a:09:32:55:9e:78` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 4 | 6 | Docker, while the lab ran |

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

5 of 10 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 58426 → 4445 [SYN]
  p0->>p1: [4] 0.000 s TCP 58426 → 4445 [PSH, ACK]
  p1-->>p0: [6] 0.004 s TCP 4445 → 58426 [PSH, ACK]
  p0->>p1: [8] 3.000 s TCP 58426 → 4445 [PSH, ACK]
  p0->>p1: [10] 5.000 s TCP 58426 → 4445 [RST, ACK]
  Note over p0,p1: 5 more frame(s) not drawn, 5 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:10 bytes:850
  ip                                     frames:10 bytes:850
    tcp                                  frames:10 bytes:850
      data                               frames:3 bytes:372
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                 4 287 bytes       6 563 bytes      10 850 bytes     0.000000000         5.0005
```

Packets (`tshark -n -r attack-shell.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 58426 → 4445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809398705 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 74 4445 → 58426 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125735344 TSecr=2809398705 WS=128
    3   0.000038   172.22.0.2 → 172.22.0.1   TCP 66 58426 → 4445 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809398705 TSecr=4125735344
    4   0.000084   172.22.0.2 → 172.22.0.1   TCP 197 58426 → 4445 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=131 TSval=2809398705 TSecr=4125735344
    5   0.000090   172.22.0.1 → 172.22.0.2   TCP 66 4445 → 58426 [ACK] Seq=1 Ack=132 Win=65152 Len=0 TSval=4125735344 TSecr=2809398705
    6   0.003792   172.22.0.1 → 172.22.0.2   TCP 81 4445 → 58426 [PSH, ACK] Seq=1 Ack=132 Win=65152 Len=15 TSval=4125735348 TSecr=2809398705
    7   0.003812   172.22.0.2 → 172.22.0.1   TCP 66 58426 → 4445 [ACK] Seq=132 Ack=16 Win=64256 Len=0 TSval=2809398709 TSecr=4125735348
    8   3.000267   172.22.0.2 → 172.22.0.1   TCP 94 58426 → 4445 [PSH, ACK] Seq=132 Ack=16 Win=64256 Len=28 TSval=2809401705 TSecr=4125735348
    9   3.040354   172.22.0.1 → 172.22.0.2   TCP 66 4445 → 58426 [ACK] Seq=16 Ack=160 Win=65152 Len=0 TSval=4125738385 TSecr=2809401705
   10   5.000479   172.22.0.2 → 172.22.0.1   TCP 66 58426 → 4445 [RST, ACK] Seq=160 Ack=16 Win=64256 Len=0 TSval=2809403706 TSecr=4125738385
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
  participant M as msfconsole shell_reverse_tcp handler (victim)
  H->>M: connect :4445
  H->>M: "Microsoft Windows [Version 6.0.6002] ... C:\Users\victim\Downloads>"
```

Rule 291 fires.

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
  {"filter": "tcp.dstport == 4445 && tcp.payload contains \"Microsoft Windows [Version\"", "min": 1, "claim": "cmd.exe banner sent by the connecting victim"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 10 frames (1..30000)
- PASS 'tcp.dstport == 4445 && tcp.payload contains "Microsoft Windows [Version"' matches 1 frame(s), expected 1..∞ [claim: cmd.exe banner sent by the connecting victim]
- PASS 'tcp' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-shell"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-shell.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-shell.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the stage and session bytes come from the real Metasploit handler (attack, attack-shell) and its own payload files; the framing needs real TCP segmentation
- **Server/client:** metasploitframework/metasploit-framework@sha256:c8fdedcdbfa6 (Metasploit 6.5.13, metasploit-payloads 2.0.257) as the attacker's handler (the lab's victim service); python:3.12-slim@sha256:5e2bdb1b0d54 running host_emu.py as the compromised host (the lab's generator)
- **Command:** `cyberlab run <lab> attack-shell`
- **Environment:** `MODE=attack-shell`, `PCAP=attack-shell`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-shell.pcap tcp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `python /lab/host_emu.py attack-shell` |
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

Generator output (last 1 lines of [`attack-shell.generator.log`](attack-shell.generator.log)):

```text
done attack-shell
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`288.meterpreter_session`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-shell` with the copy as `<lab-dir>`. It regenerates `out/attack-shell.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
