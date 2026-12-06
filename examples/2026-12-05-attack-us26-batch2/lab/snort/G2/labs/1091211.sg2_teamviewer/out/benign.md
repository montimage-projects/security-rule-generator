# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:03:28Z; regenerate with: cyberlab doc <lab> benign.pcap -->

TLS on 443, lookups of www.teamviewer.com and teamviewer.com.example.net, RTP-like UDP with 17 24 inside, HTTP on 5938; rules stay silent.

| | |
|---|---|
| Mission | TeamViewer cleartext wire markers on TCP 5938, UDP 5938 and DNS (attack) vs look-alikes (benign), for Snort 3 rules |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `1091211.sg2_teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:03:27Z |
| Frames | 36 (ether, pcap) |
| Duration | 0.035000 seconds (first packet 2025-12-05 00:00:00.000000 UTC) |
| Size | 3342 bytes |
| SHA-256 | `aec876043472120d3ca0041012b4bb4590b444b6dc423ec81714367d27e95534` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Initiator `10.0.0.1`** opened the exchange with **Responder `10.0.0.2`**. The trace is derived from `attack-dns.pcap` (a crafted trace), `attack-tcp.pcap` (a crafted trace) and `attack-udp.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are those traces' unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack-dns.pcap, attack-tcp.pcap, attack-udp.pcap by gen.py: addresses from there"]
    n0["Initiator<br/>10.0.0.1"]
    n1["Responder<br/>10.0.0.2"]
  end
  n0 -- "22 frames" --> n1
  n1 -- "14 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Initiator | `10.0.0.1` | `02:00:00:00:00:01` | — | 22 | 14 | inferred from the trace |
| Responder | `10.0.0.2` | `02:00:00:00:00:02` | — | 14 | 22 | inferred from the trace |

_Not recorded: the initiator is the host that sent the first TCP SYN (or, with no SYN, the first frame), the responder its main peer. Which one attacks is not known from the trace (in a lab capture the initiator is normally the `generator` service). A `Roles:` line at the top of this trace's section in `mechanism.md` names them._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Tools (attack.mitre.org/techniques/T1219/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ET Open 2008794/2008795 (keep-alive 17 24 1B 00 00), nDPI teamviewer.c (TCP 17 24 / 11 30; UDP bytes 11-12 = 17 24), ET Open 2060630 (*.teamviewer.com lookups) → only those bytes are reproduced; the rest is filler

## What it contains

- **Protocol:** TeamViewer over TCP 5938 and UDP 5938; DNS over UDP 53
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign
- **Mission scope:** TeamViewer remote-access traffic markers (T1219), crafted from public detector sources
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack-tcp.pcap, attack-udp.pcap, attack-dns.pcap, benign.pcap

### Exchange

20 of 36 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the responder, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Initiator<br/>10.0.0.1
  participant p1 as Responder<br/>10.0.0.2
  p0->>p1: [1] 0.000 s TCP 49800 → 443 [SYN]
  p0->>p1: [4] 0.003 s TLSv1 Client Hello[Malformed Packet]
  p1-->>p0: [6] 0.005 s TCP
  p0->>p1: [8] 0.007 s TLSv1.2 Application Data
  p1-->>p0: [10] 0.009 s TLSv1.2 [Server Hello Fragment], Ignored Unknown Record
  p0->>p1: [15] 0.014 s DNS Standard query 0x3000 A www.teamviewer.com
  p1-->>p0: [16] 0.015 s DNS Standard query response 0x3000 A www.teamviewer.com …
  p0->>p1: [17] 0.016 s DNS Standard query 0x3001 A teamviewer.com.example.net
  p1-->>p0: [18] 0.017 s DNS Standard query response 0x3001 A teamviewer.com.exam…
  p0->>p1: [19] 0.018 s DNS Standard query 0x3002 A www.example.com
  p1-->>p0: [20] 0.019 s DNS Standard query response 0x3002 A www.example.com A 1…
  p0->>p1: [21] 0.020 s DNS Standard query 0x3003 A update.microsoft.com
  p1-->>p0: [22] 0.021 s DNS Standard query response 0x3003 A update.microsoft.co…
  p0->>p1: [23] 0.022 s UDP 40000 → 5004 Len=44
  p0->>p1: [24] 0.023 s UDP 40000 → 5004 Len=44
  p0->>p1: [25] 0.024 s UDP 40000 → 5004 Len=44
  p0->>p1: [26] 0.025 s UDP 40000 → 5004 Len=44
  p0->>p1: [27] 0.026 s TCP 49900 → 5938 [SYN]
  p0->>p1: [30] 0.029 s HTTP GET / HTTP/1.1
  p1-->>p0: [32] 0.031 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 16 more frame(s) not drawn, 16 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034"]
  y-axis "frames"
  bar [2, 2, 2, 2, 2, 2, 2, 2, 3, 1, 3, 1, 3, 1, 3, 1, 2, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 19
  "DNS" : 8
  "UDP" : 4
  "TLSv1.2" : 2
  "HTTP" : 2
  "TLSv1" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:36 bytes:2742
  ip                                     frames:36 bytes:2742
    tcp                                  frames:24 bytes:1696
      tls                                frames:4 bytes:441
        _ws.malformed                    frames:1 bytes:120
        tcp.segments                     frames:1 bytes:123
          tls                            frames:1 bytes:123
      http                               frames:2 bytes:175
    udp                                  frames:12 bytes:1046
      dns                                frames:8 bytes:702
      data                               frames:4 bytes:344
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.1             <-> 10.0.0.2                  14 1125 bytes      22 1617 bytes      36 2742 bytes     0.000000000         0.0350
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 49800 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000     10.0.0.1 → 10.0.0.2     TLSv1 120 Client Hello[Malformed Packet]
    5   0.004000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 49800 [ACK] Seq=1 Ack=67 Win=65535 Len=0
    6   0.005000     10.0.0.2 → 10.0.0.1     TCP 107 [TCP segment of a reassembled PDU]
    7   0.006000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [ACK] Seq=67 Ack=54 Win=65535 Len=0
    8   0.007000     10.0.0.1 → 10.0.0.2     TLSv1.2 91 Application Data
    9   0.008000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 49800 [ACK] Seq=54 Ack=104 Win=65535 Len=0
   10   0.009000     10.0.0.2 → 10.0.0.1     TLSv1.2 123 [Server Hello Fragment], Ignored Unknown Record
   11   0.010000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [ACK] Seq=104 Ack=123 Win=65535 Len=0
   12   0.011000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [FIN, ACK] Seq=104 Ack=123 Win=65535 Len=0
   13   0.012000     10.0.0.2 → 10.0.0.1     TCP 60 443 → 49800 [FIN, ACK] Seq=123 Ack=105 Win=65535 Len=0
   14   0.013000     10.0.0.1 → 10.0.0.2     TCP 60 49800 → 443 [ACK] Seq=105 Ack=124 Win=65535 Len=0
   15   0.014000     10.0.0.1 → 10.0.0.2     DNS 78 Standard query 0x3000 A www.teamviewer.com
   16   0.015000     10.0.0.2 → 10.0.0.1     DNS 94 Standard query response 0x3000 A www.teamviewer.com A 192.0.2.80
   17   0.016000     10.0.0.1 → 10.0.0.2     DNS 86 Standard query 0x3001 A teamviewer.com.example.net
   18   0.017000     10.0.0.2 → 10.0.0.1     DNS 102 Standard query response 0x3001 A teamviewer.com.example.net A 192.0.2.81
   19   0.018000     10.0.0.1 → 10.0.0.2     DNS 75 Standard query 0x3002 A www.example.com
   20   0.019000     10.0.0.2 → 10.0.0.1     DNS 91 Standard query response 0x3002 A www.example.com A 192.0.2.82
   21   0.020000     10.0.0.1 → 10.0.0.2     DNS 80 Standard query 0x3003 A update.microsoft.com
   22   0.021000     10.0.0.2 → 10.0.0.1     DNS 96 Standard query response 0x3003 A update.microsoft.com A 192.0.2.83
   23   0.022000     10.0.0.1 → 10.0.0.2     UDP 86 40000 → 5004 Len=44
   24   0.023000     10.0.0.1 → 10.0.0.2     UDP 86 40000 → 5004 Len=44
   25   0.024000     10.0.0.1 → 10.0.0.2     UDP 86 40000 → 5004 Len=44
   26   0.025000     10.0.0.1 → 10.0.0.2     UDP 86 40000 → 5004 Len=44
   27   0.026000     10.0.0.1 → 10.0.0.2     TCP 60 49900 → 5938 [SYN] Seq=0 Win=65535 Len=0
   28   0.027000     10.0.0.2 → 10.0.0.1     TCP 60 5938 → 49900 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
   29   0.028000     10.0.0.1 → 10.0.0.2     TCP 60 49900 → 5938 [ACK] Seq=1 Ack=1 Win=65535 Len=0
   30   0.029000     10.0.0.1 → 10.0.0.2     HTTP 83 GET / HTTP/1.1 
   31   0.030000     10.0.0.2 → 10.0.0.1     TCP 60 5938 → 49900 [ACK] Seq=1 Ack=30 Win=65535 Len=0
   32   0.031000     10.0.0.2 → 10.0.0.1     HTTP 92 HTTP/1.1 200 OK 
   33   0.032000     10.0.0.1 → 10.0.0.2     TCP 60 49900 → 5938 [ACK] Seq=30 Ack=39 Win=65535 Len=0
   34   0.033000     10.0.0.1 → 10.0.0.2     TCP 60 49900 → 5938 [FIN, ACK] Seq=30 Ack=39 Win=65535 Len=0
   35   0.034000     10.0.0.2 → 10.0.0.1     TCP 60 5938 → 49900 [FIN, ACK] Seq=39 Ack=31 Win=65535 Len=0
   36   0.035000     10.0.0.1 → 10.0.0.2     TCP 60 49900 → 5938 [ACK] Seq=31 Ack=40 Win=65535 Len=0
```

</details>

## Mechanism: TeamViewer as an alternate C2 channel (T1219)

**Who is who:** crafted traces: 10.0.0.1 = TeamViewer client (compromised host), 10.0.0.2 = TeamViewer router/master server or the DNS resolver.

```mermaid
sequenceDiagram
  participant C as TeamViewer client
  participant D as DNS
  participant R as TeamViewer router :5938
  C->>D: A? masterN / routerN / pingN .teamviewer.com
  D-->>C: address
  C->>R: TCP 5938: 17 24 <cmd> ... (command frames), 17 24 1B 00 00 keep-alive
  C->>R: UDP 5938 (direct/P2P): counter byte, ..., 17 24 at bytes 11-12
```

TeamViewer frames its control messages with a fixed 0x17 0x24 header (data frames 0x11 0x30) on its own port 5938, outside TLS, so the header is visible to a sensor.

### In this trace

```mermaid
sequenceDiagram
  participant C as 10.0.0.1
  participant S as 10.0.0.2
  C->>S: TLS 443 records, DNS www.teamviewer.com, RTP-like UDP, HTTP on 5938
```

### References

- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/)
- [nDPI teamviewer.c](https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c)
- [ET Open rules](https://rules.emergingthreats.net/open/) (2008794, 2008795, 2060630)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.qry.name == \"www.teamviewer.com\"", "min": 1, "claim": "web visit look-alike"},
  {"filter": "tcp.port == 443", "min": 5},
  {"filter": "udp.port == 5938", "max": 0},
  {"filter": "tcp.dstport == 5938 && tcp.payload[0:2] == 17:24", "max": 0},
  {"filter": "ip", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 36 frames (1..500)
- PASS 'dns.qry.name == "www.teamviewer.com"' matches 2 frame(s), expected 1..∞ [claim: web visit look-alike]
- PASS 'tcp.port == 443' matches 14 frame(s), expected 5..∞
- PASS 'udp.port == 5938' matches 0 frame(s), expected 0..0
- PASS 'tcp.dstport == 5938 && tcp.payload[0:2] == 17:24' matches 0 frame(s), expected 0..0
- PASS 'ip' matches 36 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 7 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — the TeamViewer client is proprietary, GUI-only and needs its Internet master servers (no runnable implementation in an isolated lab)
- **Command:** `cyberlab craft <lab> benign.pcap --script gen.py`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack-dns.pcap` `6f05b29226a66f663394aa0bd883c9b9ef94bc23aff5612b9a7f4a2e282eeacd`
- `attack-tcp.pcap` `61477b20f76a3a558660c39d8fb2e299dde6dd41f39a113b370bd47a8225d9b4`
- `attack-udp.pcap` `1adf896b99fada8efeb855202817622c68f0d0852946efb763e343d659e83d54`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `d7a2e3558f9c3485…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091211.sg2_teamviewer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen.py` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `aec876043472120d3ca0041012b4bb4590b444b6dc423ec81714367d27e95534`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
