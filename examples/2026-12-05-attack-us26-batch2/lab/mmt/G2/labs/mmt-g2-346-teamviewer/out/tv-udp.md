# tv-udp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:09:31Z; regenerate with: cyberlab doc <lab> tv-udp.pcap -->

UDP 5938 and P2P UDP datagrams with 0x17 0x24 at offset 11, master/router DNS lookups; rule 347 fires; rule 348 fires.

| | |
|---|---|
| Mission | TeamViewer as an alternate C2 channel over TCP and UDP (crafted from public byte signatures), plus benign TLS, HTTP, DNS and a UDP media stream |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `mmt-g2-346-teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:09:30Z |
| Frames | 28 (ether, pcap) |
| Duration | 4.640001 seconds (first packet 2025-12-05 02:00:00.000000 UTC) |
| Size | 2752 bytes |
| SHA-256 | `da804c95870fe3ef4fd598ea9b29ed725552578db2817405f06c699233d7ada1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.23`**; **TeamViewer server `203.0.113.59`**; **Peer `203.0.113.77`**; **DNS `198.51.100.2`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>198.51.100.23"]
    n1["TeamViewer server<br/>203.0.113.59"]
    n2["Peer<br/>203.0.113.77"]
    n3["DNS<br/>198.51.100.2"]
  end
  n0 -- "6 frames" --> n1
  n1 -- "6 frames" --> n0
  n0 -- "6 frames" --> n2
  n2 -- "6 frames" --> n0
  n0 -- "2 frames" --> n3
  n3 -- "2 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.23` | `02:00:00:00:00:17` | — | 14 | 14 | `Roles:` line in mechanism.md |
| TeamViewer server | `203.0.113.59` | `02:00:00:00:00:fe` | — | 6 | 6 | `Roles:` line in mechanism.md |
| Peer | `203.0.113.77` | `02:00:00:00:00:fe` | — | 6 | 6 | `Roles:` line in mechanism.md |
| DNS | `198.51.100.2` | `02:00:00:00:00:fe` | — | 2 | 2 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1219 (legitimate remote access tool as C2) → the byte values nDPI teamviewer.c, ET Open 2008794/2008795/2009475/2060630 and the TeamViewer KB document, behind real headers

## What it contains

- **Protocol:** TeamViewer over TCP 5938/443/80 and UDP 5938/dynamic; DNS over UDP 53
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 346, 347, 348
- **Mission scope:** TeamViewer client traffic (TCP 5938 / fallback 443 and 80, UDP 5938 and peer-to-peer UDP, DNS lookups of its servers), for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → tv-tcp.pcap, tv-udp.pcap, benign.pcap

### Exchange

28 of 28 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.23
  participant p1 as DNS<br/>198.51.100.2
  participant p2 as TeamViewer server<br/>203.0.113.59
  participant p3 as Peer<br/>203.0.113.77
  p0->>p1: [1] 0.000 s DNS Standard query 0x1069 A master3.teamviewer.com
  p1->>p0: [2] 0.010 s DNS Standard query response 0x1069 A master3.teamviewer.c…
  p0->>p1: [3] 0.020 s DNS Standard query 0x106a A router7.teamviewer.com
  p1->>p0: [4] 0.030 s DNS Standard query response 0x106a A router7.teamviewer.c…
  p0->>p2: [5] 0.040 s UDP 53012 → 5938 Len=38
  p2->>p0: [6] 0.240 s UDP 5938 → 53012 Len=38
  p0->>p2: [7] 0.440 s UDP 53012 → 5938 Len=38
  p2->>p0: [8] 0.640 s UDP 5938 → 53012 Len=38
  p0->>p2: [9] 0.840 s UDP 53012 → 5938 Len=38
  p2->>p0: [10] 1.040 s UDP 5938 → 53012 Len=38
  p0->>p2: [11] 1.240 s UDP 53012 → 5938 Len=38
  p2->>p0: [12] 1.440 s UDP 5938 → 53012 Len=38
  p0->>p2: [13] 1.640 s UDP 53012 → 5938 Len=38
  p2->>p0: [14] 1.840 s UDP 5938 → 53012 Len=38
  p0->>p2: [15] 2.040 s UDP 53012 → 5938 Len=38
  p2->>p0: [16] 2.240 s UDP 5938 → 53012 Len=38
  p0->>p3: [17] 2.440 s UDP 61544 → 40122 Len=38
  p3->>p0: [18] 2.640 s UDP 40122 → 61544 Len=38
  p0->>p3: [19] 2.840 s UDP 61544 → 40122 Len=38
  p3->>p0: [20] 3.040 s UDP 40122 → 61544 Len=38
  p0->>p3: [21] 3.240 s UDP 61544 → 40122 Len=38
  p3->>p0: [22] 3.440 s UDP 40122 → 61544 Len=38
  p0->>p3: [23] 3.640 s UDP 61544 → 40122 Len=38
  p3->>p0: [24] 3.840 s UDP 40122 → 61544 Len=38
  p0->>p3: [25] 4.040 s UDP 61544 → 40122 Len=38
  p3->>p0: [26] 4.240 s UDP 40122 → 61544 Len=38
  p0->>p3: [27] 4.440 s UDP 61544 → 40122 Len=38
  p3->>p0: [28] 4.640 s UDP 40122 → 61544 Len=38
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6"]
  y-axis "frames"
  bar [5, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 24
  "DNS" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:28 bytes:2280
  ip                                     frames:28 bytes:2280
    udp                                  frames:28 bytes:2280
      dns                                frames:4 bytes:360
      data                               frames:24 bytes:1920
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.23        <-> 203.0.113.59               6 480 bytes       6 480 bytes      12 960 bytes     0.040000000         2.2000
198.51.100.23        <-> 203.0.113.77               6 480 bytes       6 480 bytes      12 960 bytes     2.440001000         2.2000
198.51.100.23        <-> 198.51.100.2               2 196 bytes       2 164 bytes       4 360 bytes     0.000000000         0.0300
```

Packets (`tshark -n -r tv-udp.pcap`):

```text
    1   0.000000 198.51.100.23 → 198.51.100.2 DNS 82 Standard query 0x1069 A master3.teamviewer.com
    2   0.010000 198.51.100.2 → 198.51.100.23 DNS 98 Standard query response 0x1069 A master3.teamviewer.com A 203.0.113.59
    3   0.020000 198.51.100.23 → 198.51.100.2 DNS 82 Standard query 0x106a A router7.teamviewer.com
    4   0.030000 198.51.100.2 → 198.51.100.23 DNS 98 Standard query response 0x106a A router7.teamviewer.com A 203.0.113.59
    5   0.040000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
    6   0.240000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
    7   0.440000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
    8   0.640000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
    9   0.840000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
   10   1.040000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
   11   1.240000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
   12   1.440000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
   13   1.640000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
   14   1.840000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
   15   2.040000 198.51.100.23 → 203.0.113.59 UDP 80 53012 → 5938 Len=38
   16   2.240000 203.0.113.59 → 198.51.100.23 UDP 80 5938 → 53012 Len=38
   17   2.440001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   18   2.640001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
   19   2.840001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   20   3.040001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
   21   3.240001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   22   3.440001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
   23   3.640001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   24   3.840001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
   25   4.040001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   26   4.240001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
   27   4.440001 198.51.100.23 → 203.0.113.77 UDP 80 61544 → 40122 Len=38
   28   4.640001 203.0.113.77 → 198.51.100.23 UDP 80 40122 → 61544 Len=38
```

</details>

## Mechanism: TeamViewer as a remote access C2 channel (T1219)

**Who is who:** crafted traces: the TeamViewer client is 198.51.100.23; TeamViewer's master/router server stand-in is 203.0.113.59; a peer for direct UDP is 203.0.113.77; the DNS resolver is 198.51.100.2; a web server is 203.0.113.80.

```mermaid
sequenceDiagram
  participant C as TeamViewer client
  participant D as DNS resolver
  participant R as TeamViewer router (5938)
  C->>D: A? master7.teamviewer.com, router12.teamviewer.com
  C->>R: TCP 5938: 17 24 ... (CMD), 11 30 ... (data), 17 24 1B 00 00 keep-alive
  C->>R: UDP 5938 / P2P: counter, ..., 17 24 at offset 11
  Note over C,R: falls back to TCP 443, then TCP 80 (HTTP, User-Agent DynGate)
```

TeamViewer clients connect outbound to TeamViewer's master and router servers (master*.teamviewer.com, router*.teamviewer.com) on TCP/UDP 5938, falling back to TCP 443 and 80, and may then talk peer to peer over UDP. nDPI recognises its TCP messages by the first two bytes 0x17 0x24 (then 0x11 0x30) and its UDP datagrams by 0x17 0x24 at offset 11; ET Open matches the 5-byte keep-alive 17 24 1B 00 00 and the HTTP User-Agent "Mozilla/4.0 (compatible; MSIE 6.0; DynGate)". A detector keys on those bytes, on port 5938, and on the DNS lookups of TeamViewer's server names.

### In this trace

```mermaid
sequenceDiagram
  participant C as client
  participant R as server / peer
  C->>R: 6 datagrams each way on UDP 5938
  C->>R: 6 datagrams each way on UDP 61544 to 40122
```

### References

- [T1219 Remote Access Tools](https://attack.mitre.org/techniques/T1219/)
- [nDPI teamviewer.c](https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c)
- [TeamViewer KB: Ports and URLs used by TeamViewer](https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/)
- [ET Open rules (emerging-remote_access.rules, emerging-info.rules)](https://rules.emergingthreats.net/open/suricata-7.0.3/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.port == 5938 && udp.payload[11:2] == 17:24", "min": 6, "endpoints": 2, "claim": "nDPI: UDP payload[11..12] = 0x17 0x24 on 5938"},
  {"filter": "udp.port == 40122 && udp.payload[11:2] == 17:24", "min": 6, "claim": "same framing on a dynamic peer port"},
  {"filter": "dns.qry.name matches \"^(master|router)[0-9]+\\\\.teamviewer\\\\.com$\"", "min": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 28 frames (1..10000)
- PASS 'udp.port == 5938 && udp.payload[11:2] == 17:24' matches 12 frame(s), expected 6..∞; 2 distinct source(s), expected >= 2 [claim: nDPI: UDP payload[11..12] = 0x17 0x24 on 5938]
- PASS 'udp.port == 40122 && udp.payload[11:2] == 17:24' matches 12 frame(s), expected 6..∞ [claim: same framing on a dynamic peer port]
- PASS 'dns.qry.name matches "^(master|router)[0-9]+\\.teamviewer\\.com$"' matches 4 frame(s), expected 2..∞

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft tv-udp.pcap"]
  s1["gen_tv.py in the tools container, no network"]
  s2[("out/tv-udp.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/tv-udp.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable TeamViewer implementation in a lab (proprietary GUI client that needs TeamViewer's servers); field-level rules only
- **Command:** `cyberlab craft <lab> tv-udp.pcap --script gen_tv.py -- tv-udp`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_tv.py`](../gen_tv.py) | `78899f5319fdef06…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-346-teamviewer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> tv-udp.pcap --script gen_tv.py -- tv-udp` with the copy as `<lab-dir>`. It regenerates `out/tv-udp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_tv.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `da804c95870fe3ef4fd598ea9b29ed725552578db2817405f06c699233d7ada1`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
