# tv-tcp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:23:07Z; regenerate with: cyberlab doc <lab> tv-tcp.pcap -->

TCP 5938 and 443 sessions with 0x17 0x24 / 0x11 0x30 messages and keep-alives, a DynGate HTTP request, master/router DNS lookups; rule 346: 0x17 0x24 TCP message on 5938 or 4 on another port, or DynGate UA; fires; rule 348 fires.

| | |
|---|---|
| Mission | TeamViewer as an alternate C2 channel over TCP and UDP (crafted from public byte signatures), plus benign TLS, HTTP, DNS and a UDP media stream |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `mmt-g2-346-teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:23:05Z |
| Frames | 66 (ether, pcap) |
| Duration | 1.259999 second (first packet 2025-12-05 02:00:00.000000 UTC) |
| Size | 5975 bytes |
| SHA-256 | `e58e1c70b21e4c270b93f9704df884bfd68ef46063c8c3e313f9ca7dc8750b04` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.23`**; **TeamViewer server `203.0.113.59`**; **Second TeamViewer server (443) `203.0.113.60`**; **Web fallback `203.0.113.80`**; **DNS `198.51.100.2`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>198.51.100.23"]
    n1["TeamViewer server<br/>203.0.113.59"]
    n2["Second TeamViewer server (443)<br/>203.0.113.60"]
    n3["Web fallback<br/>203.0.113.80"]
    n4["DNS<br/>198.51.100.2"]
  end
  n0 -- "14 frames" --> n1
  n0 -- "14 frames" --> n2
  n1 -- "12 frames" --> n0
  n2 -- "12 frames" --> n0
  n0 -- "6 frames" --> n3
  n3 -- "4 frames" --> n0
  n0 -- "2 frames" --> n4
  n4 -- "2 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.23` | `02:00:00:00:00:17` | — | 36 | 30 | `Roles:` line in mechanism.md |
| TeamViewer server | `203.0.113.59` | `02:00:00:00:00:fe` | — | 12 | 14 | `Roles:` line in mechanism.md |
| Second TeamViewer server (443) | `203.0.113.60` | `02:00:00:00:00:fe` | — | 12 | 14 | `Roles:` line in mechanism.md |
| Web fallback | `203.0.113.80` | `02:00:00:00:00:fe` | — | 4 | 6 | `Roles:` line in mechanism.md |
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

29 of 66 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.23
  participant p1 as DNS<br/>198.51.100.2
  participant p2 as TeamViewer server<br/>203.0.113.59
  participant p3 as Second TeamViewer server (443)<br/>203.0.113.60
  participant p4 as Web fallback<br/>203.0.113.80
  p0->>p1: [1] 0.000 s DNS Standard query 0x1005 A master7.teamviewer.com
  p1->>p0: [2] 0.010 s DNS Standard query response 0x1005 A master7.teamviewer.c…
  p0->>p1: [3] 0.020 s DNS Standard query 0x1006 A router12.teamviewer.com
  p1->>p0: [4] 0.030 s DNS Standard query response 0x1006 A router12.teamviewer.…
  p0->>p2: [5] 0.040 s TCP 49731 → 5938 [SYN]
  p0->>p2: [8] 0.100 s TCP 49731 → 5938 [PSH, ACK]
  p2->>p0: [10] 0.140 s TCP 5938 → 49731 [PSH, ACK]
  p0->>p2: [12] 0.180 s TCP 49731 → 5938 [PSH, ACK]
  p2->>p0: [14] 0.220 s TCP 5938 → 49731 [PSH, ACK]
  p0->>p2: [16] 0.260 s TCP 49731 → 5938 [PSH, ACK]
  p2->>p0: [18] 0.300 s TCP 5938 → 49731 [PSH, ACK]
  p0->>p2: [20] 0.340 s TCP 49731 → 5938 [PSH, ACK]
  p2->>p0: [22] 0.380 s TCP 5938 → 49731 [PSH, ACK]
  p0->>p2: [24] 0.420 s TCP 49731 → 5938 [PSH, ACK]
  p2->>p0: [26] 0.460 s TCP 5938 → 49731 [PSH, ACK]
  p0->>p3: [31] 0.560 s TCP 49733 → 443 [SYN]
  p0->>p3: [34] 0.620 s SSL Continuation Data
  p3->>p0: [36] 0.660 s SSL Continuation Data
  p0->>p3: [38] 0.700 s SSL Continuation Data
  p3->>p0: [40] 0.740 s SSL Continuation Data
  p0->>p3: [42] 0.780 s SSL Continuation Data
  p3->>p0: [44] 0.820 s SSL Continuation Data
  p0->>p3: [46] 0.860 s SSL Continuation Data
  p3->>p0: [48] 0.900 s SSL Continuation Data
  p0->>p3: [50] 0.940 s SSL Continuation Data
  p3->>p0: [52] 0.980 s SSL Continuation Data
  p0->>p4: [57] 1.080 s TCP 49735 → 80 [SYN]
  p0->>p4: [60] 1.140 s HTTP GET /din.aspx?s=00000000#amp;id=0#amp;client=DynGate#amp;p=1000…
  p4->>p0: [62] 1.180 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 37 more frame(s) not drawn, 37 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25"]
  y-axis "frames"
  bar [5, 2, 3, 2, 3, 3, 2, 2, 3, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 3, 2, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 50
  "SSL" : 10
  "DNS" : 4
  "HTTP" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:66 bytes:4895
  ip                                     frames:66 bytes:4895
    udp                                  frames:4 bytes:362
      dns                                frames:4 bytes:362
    tcp                                  frames:62 bytes:4533
      data                               frames:10 bytes:916
      tls                                frames:10 bytes:916
      http                               frames:2 bytes:301
```

IPv4 conversations (4, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.23        <-> 203.0.113.59              12 929 bytes      14 947 bytes      26 1876 bytes     0.040000000         0.5000
198.51.100.23        <-> 203.0.113.60              12 929 bytes      14 947 bytes      26 1876 bytes     0.559999000         0.5000
198.51.100.23        <-> 203.0.113.80               4 272 bytes       6 509 bytes      10 781 bytes     1.079999000         0.1800
198.51.100.23        <-> 198.51.100.2               2 197 bytes       2 165 bytes       4 362 bytes     0.000000000         0.0300
```

Packets (first 40 of 66) (`tshark -n -r tv-tcp.pcap`):

```text
    1   0.000000 198.51.100.23 → 198.51.100.2 DNS 82 Standard query 0x1005 A master7.teamviewer.com
    2   0.010000 198.51.100.2 → 198.51.100.23 DNS 98 Standard query response 0x1005 A master7.teamviewer.com A 203.0.113.59
    3   0.020000 198.51.100.23 → 198.51.100.2 DNS 83 Standard query 0x1006 A router12.teamviewer.com
    4   0.030000 198.51.100.2 → 198.51.100.23 DNS 99 Standard query response 0x1006 A router12.teamviewer.com A 203.0.113.59
    5   0.040000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [SYN] Seq=0 Win=65535 Len=0
    6   0.060000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    7   0.080000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    8   0.100000 198.51.100.23 → 203.0.113.59 TCP 86 49731 → 5938 [PSH, ACK] Seq=1 Ack=1 Win=65535 Len=32
    9   0.120000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [ACK] Seq=1 Ack=33 Win=65535 Len=0
   10   0.140000 203.0.113.59 → 198.51.100.23 TCP 98 5938 → 49731 [PSH, ACK] Seq=1 Ack=33 Win=65535 Len=44
   11   0.160000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=33 Ack=45 Win=65535 Len=0
   12   0.180000 198.51.100.23 → 203.0.113.59 TCP 86 49731 → 5938 [PSH, ACK] Seq=33 Ack=45 Win=65535 Len=32
   13   0.200000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [ACK] Seq=45 Ack=65 Win=65535 Len=0
   14   0.220000 203.0.113.59 → 198.51.100.23 TCP 116 5938 → 49731 [PSH, ACK] Seq=45 Ack=65 Win=65535 Len=62
   15   0.240000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=65 Ack=107 Win=65535 Len=0
   16   0.260000 198.51.100.23 → 203.0.113.59 TCP 87 49731 → 5938 [PSH, ACK] Seq=65 Ack=107 Win=65535 Len=33
   17   0.280000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [ACK] Seq=107 Ack=98 Win=65535 Len=0
   18   0.300000 203.0.113.59 → 198.51.100.23 TCP 117 5938 → 49731 [PSH, ACK] Seq=107 Ack=98 Win=65535 Len=63
   19   0.320000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=98 Ack=170 Win=65535 Len=0
   20   0.340000 198.51.100.23 → 203.0.113.59 TCP 88 49731 → 5938 [PSH, ACK] Seq=98 Ack=170 Win=65535 Len=34
   21   0.360000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [ACK] Seq=170 Ack=132 Win=65535 Len=0
   22   0.380000 203.0.113.59 → 198.51.100.23 TCP 118 5938 → 49731 [PSH, ACK] Seq=170 Ack=132 Win=65535 Len=64
   23   0.400000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=132 Ack=234 Win=65535 Len=0
   24   0.420000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [PSH, ACK] Seq=132 Ack=234 Win=65535 Len=5
   25   0.440000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [ACK] Seq=234 Ack=137 Win=65535 Len=0
   26   0.460000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [PSH, ACK] Seq=234 Ack=137 Win=65535 Len=5
   27   0.480000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=137 Ack=239 Win=65535 Len=0
   28   0.500000 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [FIN, ACK] Seq=137 Ack=239 Win=65535 Len=0
   29   0.520000 203.0.113.59 → 198.51.100.23 TCP 60 5938 → 49731 [FIN, ACK] Seq=239 Ack=138 Win=65535 Len=0
   30   0.539999 198.51.100.23 → 203.0.113.59 TCP 60 49731 → 5938 [ACK] Seq=138 Ack=240 Win=65535 Len=0
   31   0.559999 198.51.100.23 → 203.0.113.60 TCP 60 49733 → 443 [SYN] Seq=0 Win=65535 Len=0
   32   0.579999 203.0.113.60 → 198.51.100.23 TCP 60 443 → 49733 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
   33   0.599999 198.51.100.23 → 203.0.113.60 TCP 60 49733 → 443 [ACK] Seq=1 Ack=1 Win=65535 Len=0
   34   0.619999 198.51.100.23 → 203.0.113.60 SSL 86 Continuation Data
   35   0.639999 203.0.113.60 → 198.51.100.23 TCP 60 443 → 49733 [ACK] Seq=1 Ack=33 Win=65535 Len=0
   36   0.659999 203.0.113.60 → 198.51.100.23 SSL 98 Continuation Data
   37   0.679999 198.51.100.23 → 203.0.113.60 TCP 60 49733 → 443 [ACK] Seq=33 Ack=45 Win=65535 Len=0
   38   0.699999 198.51.100.23 → 203.0.113.60 SSL 86 Continuation Data
   39   0.719999 203.0.113.60 → 198.51.100.23 TCP 60 443 → 49733 [ACK] Seq=45 Ack=65 Win=65535 Len=0
   40   0.739999 203.0.113.60 → 198.51.100.23 SSL 116 Continuation Data
… 26 more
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
  participant R as server
  C->>R: TCP 5938 session (17 24, 11 30 x3 each way, keep-alive)
  C->>R: TCP 443 session to 203.0.113.60 (same messages)
  C->>R: HTTP GET, User-Agent DynGate (port 80)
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
  {"filter": "tcp.port == 5938 && tcp.payload[0:2] == 17:24", "min": 2, "claim": "nDPI: TCP payload starts 0x17 0x24 on 5938"},
  {"filter": "tcp.port == 5938 && tcp.payload == 17:24:1b:00:00", "min": 2, "endpoints": 2, "claim": "ET 2008794/2008795 keep-alive both ways"},
  {"filter": "tcp.port == 443 && (tcp.payload[0:2] == 17:24 || tcp.payload[0:2] == 11:30)", "min": 4, "claim": "fallback port, same framing"},
  {"filter": "http.user_agent contains \"DynGate\"", "min": 1, "claim": "ET 2009475 DynGate User-Agent"},
  {"filter": "dns.qry.name matches \"^(master|router)[0-9]+\\\\.teamviewer\\\\.com$\"", "min": 2, "claim": "TeamViewer KB: master*/router*.teamviewer.com"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 66 frames (1..10000)
- PASS 'tcp.port == 5938 && tcp.payload[0:2] == 17:24' matches 4 frame(s), expected 2..∞ [claim: nDPI: TCP payload starts 0x17 0x24 on 5938]
- PASS 'tcp.port == 5938 && tcp.payload == 17:24:1b:00:00' matches 2 frame(s), expected 2..∞; 2 distinct source(s), expected >= 2 [claim: ET 2008794/2008795 keep-alive both ways]
- PASS 'tcp.port == 443 && (tcp.payload[0:2] == 17:24 || tcp.payload[0:2] == 11:30)' matches 10 frame(s), expected 4..∞ [claim: fallback port, same framing]
- PASS 'http.user_agent contains "DynGate"' matches 1 frame(s), expected 1..∞ [claim: ET 2009475 DynGate User-Agent]
- PASS 'dns.qry.name matches "^(master|router)[0-9]+\\.teamviewer\\.com$"' matches 4 frame(s), expected 2..∞ [claim: TeamViewer KB: master*/router*.teamviewer.com]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft tv-tcp.pcap"]
  s1["gen_tv.py in the tools container, no network"]
  s2[("out/tv-tcp.pcap")]
  s3["verify against expect.json: 7 checks, PASS"]
  s4["out/tv-tcp.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable TeamViewer implementation in a lab (proprietary GUI client that needs TeamViewer's servers); field-level rules only
- **Command:** `cyberlab craft <lab> tv-tcp.pcap --script gen_tv.py -- tv-tcp`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_tv.py`](../gen_tv.py) | `95b5a07def45239b…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-346-teamviewer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> tv-tcp.pcap --script gen_tv.py -- tv-tcp` with the copy as `<lab-dir>`. It regenerates `out/tv-tcp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_tv.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `e58e1c70b21e4c270b93f9704df884bfd68ef46063c8c3e313f9ca7dc8750b04`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
