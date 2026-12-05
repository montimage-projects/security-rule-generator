# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:09:34Z; regenerate with: cyberlab doc <lab> benign.pcap -->

TLS on 443, HTTP on 80, DNS for www.teamviewer.com and other names, 300 RTP-like UDP datagrams; rules 346-348 stay silent.

| | |
|---|---|
| Mission | TeamViewer as an alternate C2 channel over TCP and UDP (crafted from public byte signatures), plus benign TLS, HTTP, DNS and a UDP media stream |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `mmt-g2-346-teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:09:33Z |
| Frames | 330 (ether, pcap) |
| Duration | 6.519994 seconds (first packet 2025-12-05 02:00:00.000000 UTC) |
| Size | 72221 bytes |
| SHA-256 | `a514a88d59b0d8ebacc0833c72ae56f114cd5038b00d7f399e863c44b906f683` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.23`**; **Media peer `203.0.113.77`**; **Web `203.0.113.80`**; **DNS `198.51.100.2`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>198.51.100.23"]
    n1["Media peer<br/>203.0.113.77"]
    n2["Web<br/>203.0.113.80"]
    n3["DNS<br/>198.51.100.2"]
  end
  n0 -- "300 frames" --> n1
  n0 -- "14 frames" --> n2
  n2 -- "10 frames" --> n0
  n0 -- "3 frames" --> n3
  n3 -- "3 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.23` | `02:00:00:00:00:17` | — | 317 | 13 | `Roles:` line in mechanism.md |
| Media peer | `203.0.113.77` | — | — | 0 | 300 | `Roles:` line in mechanism.md |
| Web | `203.0.113.80` | `02:00:00:00:00:fe` | — | 10 | 14 | `Roles:` line in mechanism.md |
| DNS | `198.51.100.2` | `02:00:00:00:00:fe` | — | 3 | 3 | `Roles:` line in mechanism.md |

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

30 of 330 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.23
  participant p1 as DNS<br/>198.51.100.2
  participant p2 as Web<br/>203.0.113.80
  participant p3 as Media peer<br/>203.0.113.77
  p0->>p1: [1] 0.000 s DNS Standard query 0x10cd A www.teamviewer.com
  p1->>p0: [2] 0.010 s DNS Standard query response 0x10cd A www.teamviewer.com A…
  p0->>p1: [3] 0.020 s DNS Standard query 0x10ce A www.example.com
  p1->>p0: [4] 0.030 s DNS Standard query response 0x10ce A www.example.com A 20…
  p0->>p1: [5] 0.040 s DNS Standard query 0x10cf A updates.example.net
  p1->>p0: [6] 0.050 s DNS Standard query response 0x10cf A updates.example.net …
  p0->>p2: [7] 0.060 s TCP 49801 → 443 [SYN]
  p0->>p2: [10] 0.120 s TCP
  p2->>p0: [12] 0.160 s TCP
  p0->>p2: [14] 0.200 s TCP 49801 → 443 [PSH, ACK]
  p2->>p0: [16] 0.240 s TLSv1.2 Encrypted Handshake Message, Ignored Unknown Rec…
  p0->>p2: [21] 0.340 s TCP 49803 → 80 [SYN]
  p0->>p2: [24] 0.400 s HTTP GET / HTTP/1.1
  p2->>p0: [26] 0.440 s HTTP HTTP/1.1 200 OK
  p0->>p3: [31] 0.540 s UDP 16384 → 16386 Len=172
  p0->>p3: [32] 0.560 s UDP 16384 → 16386 Len=172
  p0->>p3: [33] 0.580 s UDP 16384 → 16386 Len=172
  p0->>p3: [34] 0.600 s UDP 16384 → 16386 Len=172
  p0->>p3: [35] 0.620 s UDP 16384 → 16386 Len=172
  p0->>p3: [36] 0.640 s UDP 16384 → 16386 Len=172
  p0->>p3: [37] 0.660 s UDP 16384 → 16386 Len=172
  p0->>p3: [38] 0.680 s UDP 16384 → 16386 Len=172
  p0->>p3: [39] 0.700 s UDP 16384 → 16386 Len=172
  p0->>p3: [40] 0.720 s UDP 16384 → 16386 Len=172
  p0->>p3: [41] 0.740 s UDP 16384 → 16386 Len=172
  p0->>p3: [42] 0.760 s UDP 16384 → 16386 Len=172
  p0->>p3: [43] 0.780 s UDP 16384 → 16386 Len=172
  p0->>p3: [44] 0.800 s UDP 16384 → 16386 Len=172
  p0->>p3: [45] 0.820 s UDP 16384 → 16386 Len=172
  p0->>p3: [46] 0.840 s UDP 16384 → 16386 Len=172
  Note over p0,p1: 300 more frame(s) not drawn, 16 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5"]
  y-axis "frames"
  bar [28, 26, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 25, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 300
  "TCP" : 21
  "DNS" : 6
  "HTTP" : 2
  "TLSv1.2" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:330 bytes:66917
  ip                                     frames:330 bytes:66917
    udp                                  frames:306 bytes:64712
      dns                                frames:6 bytes:512
      data                               frames:300 bytes:64200
    tcp                                  frames:24 bytes:2205
      tls                                frames:3 bytes:760
        tcp.segments                     frames:1 bytes:315
          tls                            frames:1 bytes:315
      http                               frames:2 bytes:242
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.23        <-> 203.0.113.77               0 0 bytes       300 64 kB         300 64 kB         0.539999000         5.9800
198.51.100.23        <-> 203.0.113.80              10 1007 bytes      14 1198 bytes      24 2205 bytes     0.060000000         0.4600
198.51.100.23        <-> 198.51.100.2               3 280 bytes       3 232 bytes       6 512 bytes     0.000000000         0.0500
```

Packets (first 40 of 330) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 198.51.100.23 → 198.51.100.2 DNS 78 Standard query 0x10cd A www.teamviewer.com
    2   0.010000 198.51.100.2 → 198.51.100.23 DNS 94 Standard query response 0x10cd A www.teamviewer.com A 203.0.113.59
    3   0.020000 198.51.100.23 → 198.51.100.2 DNS 75 Standard query 0x10ce A www.example.com
    4   0.030000 198.51.100.2 → 198.51.100.23 DNS 91 Standard query response 0x10ce A www.example.com A 203.0.113.59
    5   0.040000 198.51.100.23 → 198.51.100.2 DNS 79 Standard query 0x10cf A updates.example.net
    6   0.050000 198.51.100.2 → 198.51.100.23 DNS 95 Standard query response 0x10cf A updates.example.net A 203.0.113.59
    7   0.060000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [SYN] Seq=0 Win=65535 Len=0
    8   0.080000 203.0.113.80 → 198.51.100.23 TCP 60 443 → 49801 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    9   0.100000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [ACK] Seq=1 Ack=1 Win=65535 Len=0
   10   0.120000 198.51.100.23 → 203.0.113.80 TCP 265 [TCP segment of a reassembled PDU]
   11   0.140000 203.0.113.80 → 198.51.100.23 TCP 60 443 → 49801 [ACK] Seq=1 Ack=212 Win=65535 Len=0
   12   0.160000 203.0.113.80 → 198.51.100.23 TCP 180 [TCP segment of a reassembled PDU]
   13   0.180000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [ACK] Seq=212 Ack=127 Win=65535 Len=0
   14   0.200000 198.51.100.23 → 203.0.113.80 TCP 123 49801 → 443 [PSH, ACK] Seq=212 Ack=127 Win=65535 Len=69 [TCP segment of a reassembled PDU]
   15   0.220000 203.0.113.80 → 198.51.100.23 TCP 60 443 → 49801 [ACK] Seq=127 Ack=281 Win=65535 Len=0
   16   0.240000 203.0.113.80 → 198.51.100.23 TLSv1.2 315 Encrypted Handshake Message, Ignored Unknown Record
   17   0.260000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [ACK] Seq=281 Ack=388 Win=65535 Len=0
   18   0.280000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [FIN, ACK] Seq=281 Ack=388 Win=65535 Len=0
   19   0.300000 203.0.113.80 → 198.51.100.23 TCP 60 443 → 49801 [FIN, ACK] Seq=388 Ack=282 Win=65535 Len=0
   20   0.320000 198.51.100.23 → 203.0.113.80 TCP 60 49801 → 443 [ACK] Seq=282 Ack=389 Win=65535 Len=0
   21   0.340000 198.51.100.23 → 203.0.113.80 TCP 60 49803 → 80 [SYN] Seq=0 Win=65535 Len=0
   22   0.360000 203.0.113.80 → 198.51.100.23 TCP 60 80 → 49803 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
   23   0.380000 198.51.100.23 → 203.0.113.80 TCP 60 49803 → 80 [ACK] Seq=1 Ack=1 Win=65535 Len=0
   24   0.400000 198.51.100.23 → 203.0.113.80 HTTP 150 GET / HTTP/1.1 
   25   0.420000 203.0.113.80 → 198.51.100.23 TCP 60 80 → 49803 [ACK] Seq=1 Ack=97 Win=65535 Len=0
   26   0.440000 203.0.113.80 → 198.51.100.23 HTTP 92 HTTP/1.1 200 OK 
   27   0.460000 198.51.100.23 → 203.0.113.80 TCP 60 49803 → 80 [ACK] Seq=97 Ack=39 Win=65535 Len=0
   28   0.480000 198.51.100.23 → 203.0.113.80 TCP 60 49803 → 80 [FIN, ACK] Seq=97 Ack=39 Win=65535 Len=0
   29   0.500000 203.0.113.80 → 198.51.100.23 TCP 60 80 → 49803 [FIN, ACK] Seq=39 Ack=98 Win=65535 Len=0
   30   0.520000 198.51.100.23 → 203.0.113.80 TCP 60 49803 → 80 [ACK] Seq=98 Ack=40 Win=65535 Len=0
   31   0.539999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   32   0.559999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   33   0.579999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   34   0.599999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   35   0.619999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   36   0.639999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   37   0.659999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   38   0.679999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   39   0.699999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
   40   0.719999 198.51.100.23 → 203.0.113.77 UDP 214 16384 → 16386 Len=172
… 290 more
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
  participant W as web / peer
  C->>W: TLS on 443, HTTP on 80
  C->>W: 300 RTP-like UDP datagrams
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
  {"filter": "udp", "min": 300},
  {"filter": "tcp.len > 0", "min": 6, "endpoints": 2},
  {"filter": "dns.qry.name", "min": 3},
  {"filter": "tcp.port == 5938 || udp.port == 5938", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 330 frames (1..10000)
- PASS 'udp' matches 306 frame(s), expected 300..∞
- PASS 'tcp.len > 0' matches 6 frame(s), expected 6..∞; 2 distinct source(s), expected >= 2
- PASS 'dns.qry.name' matches 6 frame(s), expected 3..∞
- PASS 'tcp.port == 5938 || udp.port == 5938' matches 0 frame(s), expected 0..0

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen_tv.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 6 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable TeamViewer implementation in a lab (proprietary GUI client that needs TeamViewer's servers); field-level rules only
- **Command:** `cyberlab craft <lab> benign.pcap --script gen_tv.py -- benign`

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
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen_tv.py -- benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_tv.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `a514a88d59b0d8ebacc0833c72ae56f114cd5038b00d7f399e863c44b906f683`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
