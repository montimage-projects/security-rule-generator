# attack-dns.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:03:25Z; regenerate with: cyberlab doc <lab> attack-dns.pcap -->

A lookups of master3/router7/ping3.teamviewer.com; rule 1091213 fires.

| | |
|---|---|
| Mission | TeamViewer cleartext wire markers on TCP 5938, UDP 5938 and DNS (attack) vs look-alikes (benign), for Snort 3 rules |
| Standards | [T1219](https://attack.mitre.org/techniques/T1219/) |
| Lab | `1091211.sg2_teamviewer` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T21:03:25Z |
| Frames | 6 (ether, pcap) |
| Duration | 0.005000 seconds (first packet 2025-12-05 00:00:00.000000 UTC) |
| Size | 656 bytes |
| SHA-256 | `6f05b29226a66f663394aa0bd883c9b9ef94bc23aff5612b9a7f4a2e282eeacd` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Initiator `10.0.0.1`** opened the exchange with **Responder `10.0.0.2`**. The trace is derived from `attack-tcp.pcap` (a crafted trace) and `attack-udp.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are those traces' unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack-tcp.pcap, attack-udp.pcap by gen.py: addresses from there"]
    n0["Initiator<br/>10.0.0.1"]
    n1["Responder<br/>10.0.0.2"]
  end
  n0 -- "3 frames" --> n1
  n1 -- "3 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Initiator | `10.0.0.1` | `02:00:00:00:00:01` | — | 3 | 3 | inferred from the trace |
| Responder | `10.0.0.2` | `02:00:00:00:00:02` | — | 3 | 3 | inferred from the trace |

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

6 of 6 frames, in order, from `tshark -n`: dashed arrows are sent by the responder, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Initiator<br/>10.0.0.1
  participant p1 as Responder<br/>10.0.0.2
  p0->>p1: [1] 0.000 s DNS Standard query 0x2000 A master3.teamviewer.com
  p1-->>p0: [2] 0.001 s DNS Standard query response 0x2000 A master3.teamviewer.c…
  p0->>p1: [3] 0.002 s DNS Standard query 0x2001 A router7.teamviewer.com
  p1-->>p0: [4] 0.003 s DNS Standard query response 0x2001 A router7.teamviewer.c…
  p0->>p1: [5] 0.004 s DNS Standard query 0x2002 A ping3.teamviewer.com
  p1-->>p0: [6] 0.005 s DNS Standard query response 0x2002 A ping3.teamviewer.com…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:6 bytes:536
  ip                                     frames:6 bytes:536
    udp                                  frames:6 bytes:536
      dns                                frames:6 bytes:536
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.1             <-> 10.0.0.2                   3 292 bytes       3 244 bytes       6 536 bytes     0.000000000         0.0050
```

Packets (`tshark -n -r attack-dns.pcap`):

```text
    1   0.000000     10.0.0.1 → 10.0.0.2     DNS 82 Standard query 0x2000 A master3.teamviewer.com
    2   0.001000     10.0.0.2 → 10.0.0.1     DNS 98 Standard query response 0x2000 A master3.teamviewer.com A 192.0.2.50
    3   0.002000     10.0.0.1 → 10.0.0.2     DNS 82 Standard query 0x2001 A router7.teamviewer.com
    4   0.003000     10.0.0.2 → 10.0.0.1     DNS 98 Standard query response 0x2001 A router7.teamviewer.com A 192.0.2.51
    5   0.004000     10.0.0.1 → 10.0.0.2     DNS 80 Standard query 0x2002 A ping3.teamviewer.com
    6   0.005000     10.0.0.2 → 10.0.0.1     DNS 96 Standard query response 0x2002 A ping3.teamviewer.com A 192.0.2.52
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
  participant D as 10.0.0.2:53
  C->>D: master3/router7/ping3.teamviewer.com
  D-->>C: answers
```

### References

- [MITRE ATT&CK T1219](https://attack.mitre.org/techniques/T1219/)
- [nDPI teamviewer.c](https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c)
- [ET Open rules](https://rules.emergingthreats.net/open/) (2008794, 2008795, 2060630)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0 && dns.qry.name matches \"\\\\.teamviewer\\\\.com$\"", "min": 3, "claim": "lookups of TeamViewer master/router/ping servers"},
  {"filter": "dns", "min": 6, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 6 frames (1..500)
- PASS 'dns.flags.response == 0 && dns.qry.name matches "\\.teamviewer\\.com$"' matches 3 frame(s), expected 3..∞ [claim: lookups of TeamViewer master/router/ping servers]
- PASS 'dns' matches 6 frame(s), expected 6..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack-dns.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/attack-dns.pcap")]
  s3["verify against expect.json: 4 checks, PASS"]
  s4["out/attack-dns.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — the TeamViewer client is proprietary, GUI-only and needs its Internet master servers (no runnable implementation in an isolated lab)
- **Command:** `cyberlab craft <lab> attack-dns.pcap --script gen.py`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack-tcp.pcap` `61477b20f76a3a558660c39d8fb2e299dde6dd41f39a113b370bd47a8225d9b4`
- `attack-udp.pcap` `1adf896b99fada8efeb855202817622c68f0d0852946efb763e343d659e83d54`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `d7a2e3558f9c3485…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091211.sg2_teamviewer`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack-dns.pcap --script gen.py` with the copy as `<lab-dir>`. It regenerates `out/attack-dns.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `6f05b29226a66f663394aa0bd883c9b9ef94bc23aff5612b9a7f4a2e282eeacd`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
