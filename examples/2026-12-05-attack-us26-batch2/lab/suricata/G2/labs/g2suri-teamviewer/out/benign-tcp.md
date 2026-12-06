# benign-tcp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:58Z; regenerate with: cyberlab doc <lab> benign-tcp.pcap -->

TLS-looking exchange, no marker.

| | |
|---|---|
| Mission | synthetic TeamViewer TCP/UDP 5938 framing for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `g2suri-teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:06:16Z |
| Frames | 10 (ether, pcap) |
| Duration | 0.009000 seconds (first packet 2023-11-14 22:13:20.000000 UTC) |
| Size | 869 bytes |
| SHA-256 | `28f0705fd93cba126e58be70ff7a0b806f61064a0772d9811e5bb51e51d049f1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.0.0.1`** talks to **Server `10.0.0.2`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.0.0.1"]
    n1["Server<br/>10.0.0.2"]
  end
  n0 -- "6 frames" --> n1
  n1 -- "4 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.0.0.1` | `02:00:00:00:00:01` | — | 6 | 4 | craft_pcap.py's fixed addresses |
| Server | `10.0.0.2` | `02:00:00:00:00:02` | — | 4 | 6 | craft_pcap.py's fixed addresses |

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

3 of 10 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.0.0.1
  participant p1 as Server<br/>10.0.0.2
  p0->>p1: [1] 0.000 s TCP 40000 → 443 [SYN]
  p0->>p1: [4] 0.003 s TCP
  p1-->>p0: [6] 0.005 s TLSv1.2 Server Hello
  Note over p0,p1: 7 more frame(s) not drawn, 7 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1, 1, 1, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 9
  "TLSv1.2" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:10 bytes:685
  ip                                     frames:10 bytes:685
    tcp                                  frames:10 bytes:685
      tls                                frames:2 bytes:205
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.1             <-> 10.0.0.2                   4 281 bytes       6 404 bytes      10 685 bytes     0.000000000         0.0090
```

Packets (`tshark -n -r benign-tcp.pcap`):

```text
    1   0.000000     10.0.0.1 → 10.0.0.2     TCP 60 40000 → 443 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 40000 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000     10.0.0.1 → 10.0.0.2     TCP 60 40000 → 443 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000     10.0.0.1 → 10.0.0.2     TCP 104 [TCP segment of a reassembled PDU]
    5   0.004000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 40000 [ACK] Seq=1 Ack=51 Win=65535 Len=0
    6   0.005000     10.0.0.2 → 10.0.0.1     TLSv1.2 101 Server Hello
    7   0.006000     10.0.0.1 → 10.0.0.2     TCP 60 40000 → 443 [ACK] Seq=51 Ack=48 Win=65535 Len=0
    8   0.007000     10.0.0.1 → 10.0.0.2     TCP 60 40000 → 443 [FIN, ACK] Seq=51 Ack=48 Win=65535 Len=0
    9   0.008000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 40000 [FIN, ACK] Seq=48 Ack=52 Win=65535 Len=0
   10   0.009000     10.0.0.1 → 10.0.0.2     TCP 60 40000 → 443 [ACK] Seq=52 Ack=49 Win=65535 Len=0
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
  C->>S: TLS record
  S-->>C: TLS record
```

Synthetic; stays silent.

### References

- [nDPI teamviewer.c](https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/teamviewer.c) — the 17 24 magic on TCP and UDP
- [ET Open emerging.rules (suricata-7.0.3)](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) — sid 2008794/2008795 keep-alive
- [Ports and URLs used by TeamViewer](https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/) — TCP/UDP 5938 primary, 443 and 80 fallback
- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/) — Remote Access Tools

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.len > 0", "min": 2},
  {"filter": "tcp.payload[0:2] == 17:24", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 10 frames (1..10000)
- PASS 'tcp.len > 0' matches 2 frame(s), expected 2..∞
- PASS 'tcp.payload[0:2] == 17:24' matches 0 frame(s), expected 0..0

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign-tcp.pcap"]
  s1["craft_pcap.py in the tools container, no network"]
  s2[("out/benign-tcp.pcap")]
  s3["verify against expect.json: 4 checks, PASS"]
  s4["out/benign-tcp.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — TeamViewer is closed-source, needs its cloud (master*.teamviewer.com) and has no Linux headless build usable in an offline lab
- **Command:** `cyberlab craft <lab> benign-tcp.pcap -- --parent tcp:dport=443 --payloads-file payloads-benign-tcp.txt`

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
3. Run `cyberlab craft <lab-dir> benign-tcp.pcap -- --parent tcp:dport=443 --payloads-file payloads-benign-tcp.txt` with the copy as `<lab-dir>`. It regenerates `out/benign-tcp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file.** `craft_pcap.py` is deterministic: fixed addresses, ports and sequence numbers, timestamps 1 ms apart from `--start` (default 1700000000). The same inputs give the same bytes, so the rerun's sha256 must be `28f0705fd93cba126e58be70ff7a0b806f61064a0772d9811e5bb51e51d049f1`.
