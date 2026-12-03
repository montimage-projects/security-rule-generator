# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:41:01Z; regenerate with: cyberlab doc <lab> benign.pcap -->

A length-prefixed ordinary Windows PE download (MZ 90 00 03 … DOS header), a look-alike binary transfer on the same port; rules 1094030-1094031 stay silent.

| | |
|---|---|
| Mission | Traces of a Metasploit multi/handler staging a Windows Meterpreter reverse_tcp payload (x86 and x64) to a compromised host, and of a benign length-prefixed PE download, for Suricata rules 1094030-1094031 (Infiltration session stage) |
| Standards | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1095](https://attack.mitre.org/techniques/T1095/) |
| Lab | `msf-meterpreter` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:40:26Z |
| Frames | 8 (ether, pcap) |
| Duration | 0.000284 seconds (first packet 2026-12-03 10:40:11.121326 UTC) |
| Size | 6757 bytes |
| SHA-256 | `79733e103417489fdd14c1df2fd6acc9af667462ea118c4fe5acb0e29d6dd98b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.22.0.1`** (lab service `victim`, `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9"]
  end
  n0 -- "4 frames" --> n1
  n1 -- "4 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `a6:fb:d3:1c:4b:e7` | `generator` (`python:3.12-slim`) | 4 | 4 | Docker, while the lab ran |
| Server | `172.22.0.1` | `f2:28:5d:e3:3b:bf` | `victim` (`metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9`) | 4 | 4 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

2 of 8 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 57266 → 4444 [SYN]
  p1-->>p0: [4] 0.000 s TCP 4444 → 57266 [PSH, ACK]
  Note over p0,p1: 6 more frame(s) not drawn, 6 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0"]
  y-axis "frames"
  bar [8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:8 bytes:6605
  ip                                     frames:8 bytes:6605
    tcp                                  frames:8 bytes:6605
      data                               frames:1 bytes:6127
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                 4 6333 bytes       4 272 bytes       8 6605 bytes     0.000000000         0.0003
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 57266 → 4444 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811456519 TSecr=0 WS=128
    2   0.000015   172.22.0.1 → 172.22.0.2   TCP 74 4444 → 57266 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127793158 TSecr=2811456519 WS=128
    3   0.000026   172.22.0.2 → 172.22.0.1   TCP 66 57266 → 4444 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811456519 TSecr=4127793158
    4   0.000217   172.22.0.1 → 172.22.0.2   TCP 6127 4444 → 57266 [PSH, ACK] Seq=1 Ack=1 Win=65280 Len=6061 TSval=4127793159 TSecr=2811456519
    5   0.000227   172.22.0.2 → 172.22.0.1   TCP 66 57266 → 4444 [ACK] Seq=1 Ack=6062 Win=76288 Len=0 TSval=2811456520 TSecr=4127793159
    6   0.000245   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 57266 [FIN, ACK] Seq=6062 Ack=1 Win=65280 Len=0 TSval=4127793159 TSecr=2811456520
    7   0.000274   172.22.0.2 → 172.22.0.1   TCP 66 57266 → 4444 [FIN, ACK] Seq=1 Ack=6063 Win=76288 Len=0 TSval=2811456520 TSecr=4127793159
    8   0.000284   172.22.0.1 → 172.22.0.2   TCP 66 4444 → 57266 [ACK] Seq=6063 Ack=2 Win=65280 Len=0 TSval=4127793159 TSecr=2811456520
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
  participant C as Client
  participant S as Server
  C->>S: connect 4444
  S-->>C: len + ordinary Windows PE (4d 5a 90 00 03 00 ...)
```
A benign length-prefixed PE download (normal MZ/DOS header) on the same port; rules 1094030-1094031 stay silent.

### References

- [MITRE ATT&CK T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/) — the compromise via a downloaded file
- [MITRE ATT&CK T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) — the raw-TCP C2 channel
- [Metasploit Framework](https://github.com/rapid7/metasploit-framework) — lib/msf/core/payload/windows/meterpreter_loader.rb (x86) and x64/meterpreter_loader.rb (the asm_invoke_metsrv bootstrap)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 4444", "min": 1, "endpoints": 2},
  {"filter": "frame contains 4d:5a:90:00", "min": 1, "claim": "an ordinary Windows PE (MZ 90 00) is downloaded"},
  {"filter": "frame contains 4d:5a:e8:00:00:00:00:5b", "max": 0, "claim": "not the Meterpreter bootstrap"},
  {"filter": "frame contains 4d:5a:41:52:55:48:89:e5", "max": 0, "claim": "not the x64 Meterpreter bootstrap"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 8 frames (1..20000)
- PASS 'tcp.port == 4444' matches 8 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'frame contains 4d:5a:90:00' matches 1 frame(s), expected 1..∞ [claim: an ordinary Windows PE (MZ 90 00) is downloaded]
- PASS 'frame contains 4d:5a:e8:00:00:00:00:5b' matches 0 frame(s), expected 0..0 [claim: not the Meterpreter bootstrap]
- PASS 'frame contains 4d:5a:41:52:55:48:89:e5' matches 0 frame(s), expected 0..0 [claim: not the x64 Meterpreter bootstrap]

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

- **Generator:** lab — the staged bytes must be the real handler's, with real TCP framing; a crafted trace could not prove the signature matches current Metasploit
- **Server/client:** victim metasploitframework/metasploit-framework@sha256:c8fded… (Metasploit 6.5.13, the attacker's handler); generator python:3.12-slim stdlib emulator (the compromised host)
- **Stand-ins:** none (addresses are Docker's; the rule keys on payload bytes, not addresses)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 4444` (network of `service:victim`) |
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

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
received 6061 bytes, length prefix 6057, stage starts 4d5a90000300000004000000ffff000000000000
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`msf-meterpreter`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
