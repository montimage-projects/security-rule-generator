# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:29Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Two DRSUAPI sessions (plain and packet privacy) doing DRSBind, DRSCrackNames, DRSDomainControllerInfo, DRSUnbind, no replication (mode benign).

| | |
|---|---|
| Mission | DCSync DRSUAPI replication requests (crafted) and benign DRSUAPI name lookups |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) |
| Lab | `1091301.dcsync_drsuapi` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:50:40Z |
| Frames | 80 (ether, pcap) |
| Duration | 0.053496 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 8892 bytes |
| SHA-256 | `72ef72d0b819588e4a854de1801ca3d195a759279c88f27fee50826de9361879` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.21`** talks to **Server `10.26.3.10`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.21"]
    n1["Server<br/>10.26.3.10"]
  end
  n0 -- "44 frames" --> n1
  n1 -- "36 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.21` | `02:00:00:00:00:01` | — | 44 | 36 | `Roles:` line in mechanism.md |
| Server | `10.26.3.10` | `02:00:00:00:00:02` | — | 36 | 44 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | OS Credential Dumping: DCSync (attack.mitre.org/techniques/T1003/006/, fetched 2026-12-05) |
| Other | — | MS-DRSR via impacket drsuapi.py (interface e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0, IDL_DRSGetNCChanges opnum 3) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** mimikatz lsadump::dcsync (gentilkiwi/mimikatz kuhl_m_lsadump_dc.c: ncacn_ip_tcp binding to the DC, DRSCrackNames/DRSDomainControllerInfo lookups, DRSBind, IDL_DRSGetNCChanges, DRSUnbind) re-expressed as DCE/RPC PDUs with zero-filled stubs

## What it contains

- **Protocol:** DCE/RPC over TCP (ncacn_ip_tcp): endpoint mapper 135, DRSUAPI on dynamic port 49667
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091301
- **Mission scope:** crafted (synthetic) traces for Snort 3 rule(s) 1091301 (issue #91 batch 2, group G3, T1003.006)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack-tcp.pcap, attack-tcp-sealed.pcap, benign.pcap

### Exchange

30 of 80 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.21
  participant p1 as Server<br/>10.26.3.10
  p0->>p1: [1] 0.000 s TCP 50101 → 135 [SYN]
  p0->>p1: [4] 0.002 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context item…
  p1-->>p0: [6] 0.004 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit: …
  p0->>p1: [8] 0.005 s EPM Map request[Long frame (44 bytes)]
  p1-->>p0: [10] 0.006 s EPM Map response[Long frame (112 bytes)]
  p0->>p1: [15] 0.009 s TCP 50102 → 49667 [SYN]
  p0->>p1: [18] 0.011 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [20] 0.012 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [22] 0.014 s DRSUAPI DsBind request[Long frame (64 bytes)]
  p1-->>p0: [24] 0.015 s DRSUAPI DsBind response[Long frame (76 bytes)]
  p0->>p1: [26] 0.017 s DRSUAPI DsCrackNames request[Long frame (68 bytes)]
  p1-->>p0: [28] 0.018 s DRSUAPI DsCrackNames response[Long frame (116 bytes)]
  p0->>p1: [30] 0.020 s DRSUAPI DsGetDomainControllerInfo request[Long frame (4 …
  p1-->>p0: [32] 0.021 s DRSUAPI DsGetDomainControllerInfo response[Long frame (2…
  p0->>p1: [34] 0.023 s DRSUAPI DsUnbind request
  p1-->>p0: [36] 0.024 s DRSUAPI DsUnbind response
  p0->>p1: [41] 0.027 s TCP 50103 → 135 [SYN]
  p0->>p1: [44] 0.029 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [46] 0.030 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [48] 0.032 s EPM Map request[Long frame (44 bytes)]
  p1-->>p0: [50] 0.033 s EPM Map response[Long frame (112 bytes)]
  p0->>p1: [55] 0.036 s TCP 50104 → 49667 [SYN]
  p0->>p1: [58] 0.038 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [60] 0.039 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [62] 0.041 s DRSUAPI DsBind request
  p1-->>p0: [64] 0.042 s DRSUAPI DsBind response
  p0->>p1: [66] 0.044 s DRSUAPI DsCrackNames request
  p1-->>p0: [68] 0.045 s DRSUAPI DsCrackNames response
  p0->>p1: [70] 0.047 s DRSUAPI DsCrackNames request
  p1-->>p0: [72] 0.048 s DRSUAPI DsCrackNames response
  Note over p0,p1: 50 more frame(s) not drawn, 48 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044", "0.046", "0.048", "0.05", "0.052"]
  y-axis "frames"
  bar [3, 3, 3, 4, 4, 2, 3, 3, 2, 3, 3, 2, 4, 4, 2, 3, 3, 4, 3, 3, 2, 3, 3, 2, 3, 3, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 52
  "DRSUAPI" : 16
  "DCERPC" : 8
  "EPM" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:80 bytes:7588
  ip                                     frames:80 bytes:7588
    tcp                                  frames:80 bytes:7588
      dcerpc                             frames:28 bytes:4780
        epm                              frames:4 bytes:768
        drsuapi                          frames:16 bytes:3004
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.21           <-> 10.26.3.10                36 3824 bytes      44 3764 bytes      80 7588 bytes     0.000000000         0.0535
```

Packets (first 40 of 80) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.10 → 10.26.3.21   TCP 54 135 → 50101 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.21 → 10.26.3.10   DCERPC 126 Bind: call_id: 1, Fragment: Single, 1 context items: EPMv4 V3.0 (32bit NDR)
    5   0.002500   10.26.3.10 → 10.26.3.21   TCP 54 135 → 50101 [ACK] Seq=1 Ack=73 Win=64240 Len=0
    6   0.003500   10.26.3.10 → 10.26.3.21   DCERPC 114 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
    7   0.004000   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [ACK] Seq=73 Ack=61 Win=64240 Len=0
    8   0.005000   10.26.3.21 → 10.26.3.10   EPM 154 Map request[Long frame (44 bytes)]
    9   0.005500   10.26.3.10 → 10.26.3.21   TCP 54 135 → 50101 [ACK] Seq=61 Ack=173 Win=64240 Len=0
   10   0.006499   10.26.3.10 → 10.26.3.21   EPM 230 Map response[Long frame (112 bytes)]
   11   0.006999   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [ACK] Seq=173 Ack=237 Win=64240 Len=0
   12   0.007499   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [FIN, ACK] Seq=173 Ack=237 Win=64240 Len=0
   13   0.007999   10.26.3.10 → 10.26.3.21   TCP 54 135 → 50101 [FIN, ACK] Seq=237 Ack=174 Win=64240 Len=0
   14   0.008499   10.26.3.21 → 10.26.3.10   TCP 54 50101 → 135 [ACK] Seq=174 Ack=238 Win=64240 Len=0
   15   0.008999   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [SYN] Seq=0 Win=64240 Len=0
   16   0.009499   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
   17   0.009999   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=1 Ack=1 Win=64240 Len=0
   18   0.010999   10.26.3.21 → 10.26.3.10   DCERPC 126 Bind: call_id: 1, Fragment: Single, 1 context items: DRSUAPI V4.0 (32bit NDR)
   19   0.011499   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [ACK] Seq=1 Ack=73 Win=64240 Len=0
   20   0.012499   10.26.3.10 → 10.26.3.21   DCERPC 114 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
   21   0.012999   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=73 Ack=61 Win=64240 Len=0
   22   0.013999   10.26.3.21 → 10.26.3.10   DRSUAPI 150 DsBind request[Long frame (64 bytes)]
   23   0.014499   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [ACK] Seq=61 Ack=169 Win=64240 Len=0
   24   0.015499   10.26.3.10 → 10.26.3.21   DRSUAPI 182 DsBind response[Long frame (76 bytes)]
   25   0.015999   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=169 Ack=189 Win=64240 Len=0
   26   0.016999   10.26.3.21 → 10.26.3.10   DRSUAPI 174 DsCrackNames request[Long frame (68 bytes)]
   27   0.017499   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [ACK] Seq=189 Ack=289 Win=64240 Len=0
   28   0.018499   10.26.3.10 → 10.26.3.21   DRSUAPI 206 DsCrackNames response[Long frame (116 bytes)]
   29   0.018999   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=289 Ack=341 Win=64240 Len=0
   30   0.019999   10.26.3.21 → 10.26.3.10   DRSUAPI 110 DsGetDomainControllerInfo request[Long frame (4 bytes)]
   31   0.020498   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [ACK] Seq=341 Ack=345 Win=64240 Len=0
   32   0.021498   10.26.3.10 → 10.26.3.21   DRSUAPI 334 DsGetDomainControllerInfo response[Long frame (244 bytes)]
   33   0.021998   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=345 Ack=621 Win=64240 Len=0
   34   0.022998   10.26.3.21 → 10.26.3.10   DRSUAPI 98 DsUnbind request
   35   0.023498   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [ACK] Seq=621 Ack=389 Win=64240 Len=0
   36   0.024498   10.26.3.10 → 10.26.3.21   DRSUAPI 102 DsUnbind response
   37   0.024998   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=389 Ack=669 Win=64240 Len=0
   38   0.025498   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [FIN, ACK] Seq=389 Ack=669 Win=64240 Len=0
   39   0.025998   10.26.3.10 → 10.26.3.21   TCP 54 49667 → 50102 [FIN, ACK] Seq=669 Ack=390 Win=64240 Len=0
   40   0.026498   10.26.3.21 → 10.26.3.10   TCP 54 50102 → 49667 [ACK] Seq=390 Ack=670 Win=64240 Len=0
… 40 more
```

</details>

## Mechanism: DCSync DRSUAPI replication requests (crafted) and benign DRSUAPI name lookups

**Who is who:** client = 10.26.3.21 (domain-joined host running the DCSync tool); server = 10.26.3.10 (domain controller). Crafted traces: addresses are fixed by the generator.

mimikatz lsadump::dcsync (gentilkiwi/mimikatz kuhl_m_lsadump_dc.c: ncacn_ip_tcp binding to the DC, DRSCrackNames/DRSDomainControllerInfo lookups, DRSBind, IDL_DRSGetNCChanges, DRSUnbind) re-expressed as DCE/RPC PDUs with zero-filled stubs.

### In this trace

Crafted (synthetic) by `python3 gen_dcsync.py benign` with wire.py frame builders: two DRSUAPI sessions (plain and packet privacy) doing DRSBind, DRSCrackNames, DRSDomainControllerInfo, DRSUnbind, no replication.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2", "min": 2, "claim": "DRSUAPI binds"},
  {"filter": "tcp.dstport == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 12", "min": 2, "claim": "DRSCrackNames"},
  {"filter": "tcp.dstport == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 3", "max": 0, "claim": "no DRSGetNCChanges"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 80 frames (1..5000)
- PASS 'dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2' matches 2 frame(s), expected 2..∞ [claim: DRSUAPI binds]
- PASS 'tcp.dstport == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 12' matches 3 frame(s), expected 2..∞ [claim: DRSCrackNames]
- PASS 'tcp.dstport == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 3' matches 0 frame(s), expected 0..0 [claim: no DRSGetNCChanges]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen_dcsync.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> benign.pcap --script gen_dcsync.py -- benign`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_dcsync.py`](../gen_dcsync.py) | `9f354601471678f0…` | same |
| [`wire.py`](../wire.py) | `4e5cb3f7612143fa…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091301.dcsync_drsuapi`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen_dcsync.py -- benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_dcsync.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `72ef72d0b819588e4a854de1801ca3d195a759279c88f27fee50826de9361879`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
