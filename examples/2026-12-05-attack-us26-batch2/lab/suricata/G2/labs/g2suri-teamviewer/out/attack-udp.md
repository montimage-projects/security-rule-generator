# attack-udp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:58Z; regenerate with: cyberlab doc <lab> attack-udp.pcap -->

UDP 5938: four datagrams with the marker at bytes 11-12.

| | |
|---|---|
| Mission | synthetic TeamViewer TCP/UDP 5938 framing for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `g2suri-teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:06:09Z |
| Frames | 4 (ether, pcap) |
| Duration | 0.003000 seconds (first packet 2023-11-14 22:13:20.000000 UTC) |
| Size | 328 bytes |
| SHA-256 | `8fe95ef7d7fa9db5dd6f0bd3a105f92b66c094a9425814f9b28c8b2a8de15c68` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `10.0.0.1`** attacks **Victim `10.0.0.2`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Attacker<br/>10.0.0.1"]
    n1["Victim<br/>10.0.0.2"]
  end
  n0 -- "2 frames" --> n1
  n1 -- "2 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `10.0.0.1` | `02:00:00:00:00:01` | — | 2 | 2 | craft_pcap.py's fixed addresses |
| Victim | `10.0.0.2` | `02:00:00:00:00:02` | — | 2 | 2 | craft_pcap.py's fixed addresses |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools (attack.mitre.org/techniques/T1219/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nDPI src/lib/protocols/teamviewer.c (TCP payload starts 17 24; UDP payload[0]=0, payload[11..12]=17 24) and ET Open sid 2008794/2008795 (keep-alive 17 24 1B 00 00) → only those documented bytes, the rest filler

## What it contains

- **Protocol:** TeamViewer over TCP 5938 (tcp:port=5938) and UDP 5938 (udp:dport=5938)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** TeamViewer client/server framing on TCP and UDP 5938, crafted from public detection sources, for suricata-rule-generator

### Exchange

4 of 4 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>10.0.0.1
  participant p1 as Victim<br/>10.0.0.2
  p0->>p1: [1] 0.000 s UDP 40000 → 5938 Len=18
  p1-->>p0: [2] 0.001 s UDP 5938 → 40000 Len=18
  p0->>p1: [3] 0.002 s UDP 40000 → 5938 Len=18
  p1-->>p0: [4] 0.003 s UDP 5938 → 40000 Len=18
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003"]
  y-axis "frames"
  bar [1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:4 bytes:240
  ip                                     frames:4 bytes:240
    udp                                  frames:4 bytes:240
      data                               frames:4 bytes:240
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.1             <-> 10.0.0.2                   2 120 bytes       2 120 bytes       4 240 bytes     0.000000000         0.0030
```

Packets (`tshark -n -r attack-udp.pcap`):

```text
    1   0.000000     10.0.0.1 → 10.0.0.2     UDP 60 40000 → 5938 Len=18
    2   0.001000     10.0.0.2 → 10.0.0.1     UDP 60 5938 → 40000 Len=18
    3   0.002000     10.0.0.1 → 10.0.0.2     UDP 60 40000 → 5938 Len=18
    4   0.003000     10.0.0.2 → 10.0.0.1     UDP 60 5938 → 40000 Len=18
```

</details>

## Mechanism: TeamViewer TCP/UDP 5938 framing (synthetic)

**Who is who:** crafted traces: the client (TeamViewer endpoint) is 10.0.0.1, the TeamViewer server is 10.0.0.2 (craft_pcap.py fixed addresses).

```mermaid
sequenceDiagram
  participant C as client 10.0.0.1
  participant S as server 10.0.0.2
  C->>S: TCP/UDP 5938 packet starting 17 24
  S-->>C: 17 24 reply
```

TeamViewer prefers outbound TCP/UDP 5938. Its packets carry the 0x17 0x24 magic: at offset 0 on TCP, at offset 11 on UDP (nDPI). Only those bytes come from sources; the rest is filler, so these traces show how the writer read the sources, not a real session.

### In this trace

```mermaid
sequenceDiagram
  participant C as client
  participant S as server
  C->>S: UDP 5938, bytes 11-12 = 17 24
  S-->>C: same framing
```

Synthetic; the UDP rule must fire.

### References

- [nDPI teamviewer.c](https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/teamviewer.c) — the 17 24 magic on TCP and UDP
- [ET Open emerging.rules (suricata-7.0.3)](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) — sid 2008794/2008795 keep-alive
- [Ports and URLs used by TeamViewer](https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/) — TCP/UDP 5938 primary, 443 and 80 fallback
- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/) — Remote Access Tools

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport == 5938 && udp.payload[11:2] == 17:24", "min": 2, "claim": "UDP bytes 11-12 = 17 24 (nDPI teamviewer.c)"},
  {"filter": "udp.srcport == 5938", "min": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 4 frames (1..10000)
- PASS 'udp.dstport == 5938 && udp.payload[11:2] == 17:24' matches 2 frame(s), expected 2..∞ [claim: UDP bytes 11-12 = 17 24 (nDPI teamviewer.c)]
- PASS 'udp.srcport == 5938' matches 2 frame(s), expected 2..∞

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack-udp.pcap"]
  s1["craft_pcap.py in the tools container, no network"]
  s2[("out/attack-udp.pcap")]
  s3["verify against expect.json: 4 checks, PASS"]
  s4["out/attack-udp.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — TeamViewer is closed-source, needs its cloud (master*.teamviewer.com) and has no Linux headless build usable in an offline lab
- **Command:** `cyberlab craft <lab> attack-udp.pcap -- --parent udp:dport=5938 --payloads-file payloads-udp.txt`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`payloads-benign-tcp.txt`](../payloads-benign-tcp.txt) | `6a043dd25ed5e316…` | same |
| [`payloads-benign-udp.txt`](../payloads-benign-udp.txt) | `f0efe3e729eeb54a…` | same |
| [`payloads-tcp.txt`](../payloads-tcp.txt) | `3d6ad6dc4c75bf27…` | same |
| [`payloads-udp.txt`](../payloads-udp.txt) | `e9daa1181511b687…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-teamviewer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack-udp.pcap -- --parent udp:dport=5938 --payloads-file payloads-udp.txt` with the copy as `<lab-dir>`. It regenerates `out/attack-udp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file.** `craft_pcap.py` is deterministic: fixed addresses, ports and sequence numbers, timestamps 1 ms apart from `--start` (default 1700000000). The same inputs give the same bytes, so the rerun's sha256 must be `8fe95ef7d7fa9db5dd6f0bd3a105f92b66c094a9425814f9b28c8b2a8de15c68`.
