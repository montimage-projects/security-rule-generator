# attack-legacy-sealed.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:30Z; regenerate with: cyberlab doc <lab> attack-legacy-sealed.pcap -->

The same with RPC packet privacy (auth level 6) placeholder verifiers (mode attack-legacy-sealed).

| | |
|---|---|
| Mission | Remote session enumeration (quser/qwinsta) over MS-TSTS named pipes (crafted) and benign SMB RPC |
| Standards | [T1033](https://attack.mitre.org/techniques/T1033/) |
| Lab | `1091305.tsts_session_enum` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:50:45Z |
| Frames | 66 (ether, pcap) |
| Duration | 0.047497 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 11821 bytes |
| SHA-256 | `9c5150f939eb7ae5c592056f6300e4d5c91297425ae3c40192a3a6bdd94ecf33` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.31`**; **Server `10.26.3.40`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.31"]
    n1["Server<br/>10.26.3.40"]
  end
  n0 -- "34 frames" --> n1
  n1 -- "32 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.31` | `02:00:00:00:00:01` | — | 34 | 32 | `Roles:` line in mechanism.md |
| Server | `10.26.3.40` | `02:00:00:00:00:02` | — | 32 | 34 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery (attack.mitre.org/techniques/T1033/, fetched 2026-12-05) |
| Other | — | MS-TSTS via impacket tsts.py (LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed v1.0 opnums 0/1/3/5 |
| Other | — | TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 v1.0 opnums 0/1/5 |
| Other | — | TermSrvSession 484809d6-4239-471b-b5bc-61df8c23ac48) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** quser /server:<host> and qwinsta /server:<host> call winsta.dll, which reaches the remote Terminal Services RPC interfaces over SMB named pipes; the generator writes SMB2 negotiate, NTLMSSP session setup with placeholder tokens, IPC$ tree connect, pipe CREATE, bind (WRITE/READ), calls (IOCTL FSCTL_PIPE_TRANSCEIVE) with zero stubs

## What it contains

- **Protocol:** SMB2 on TCP 445, DCE/RPC over named pipes \\pipe\\Ctx_WinStation_API_service and \\pipe\\LSM_API_service
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091305, 1091306
- **Mission scope:** crafted (synthetic) traces for Snort 3 rule(s) 1091305, 1091306 (issue #91 batch 2, group G3, T1033)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack-legacy.pcap, attack-legacy-sealed.pcap, attack-lsm.pcap, benign.pcap

### Exchange

30 of 66 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.31
  participant p1 as Server<br/>10.26.3.40
  p0->>p1: [1] 0.000 s TCP 50201 → 445 [SYN]
  p0->>p1: [4] 0.002 s SMB2 Negotiate Protocol Request
  p1->>p0: [6] 0.004 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.005 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1->>p0: [10] 0.006 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [12] 0.008 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: \
  p1->>p0: [14] 0.009 s SMB2 Session Setup Response
  p0->>p1: [16] 0.011 s SMB2 Tree Connect Request Tree: \\10.26.3.40\IPC$
  p1->>p0: [18] 0.012 s SMB2 Tree Connect Response
  p0->>p1: [20] 0.014 s SMB2 Create Request File: Ctx_WinStation_API_service
  p1->>p0: [22] 0.015 s SMB2 Create Response File: Ctx_WinStation_API_service
  p0->>p1: [24] 0.017 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1->>p0: [26] 0.018 s SMB2 Write Response
  p0->>p1: [28] 0.020 s SMB2 Read Request Len:4280 Off:0 File: Ctx_WinStation_AP…
  p1->>p0: [30] 0.021 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [32] 0.023 s DCERPC Request: call_id: 2, Fragment: Single, opnum: 0, …
  p1->>p0: [34] 0.024 s DCERPC Response: call_id: 2, Fragment: Single, Ctx: 0 5c…
  p0->>p1: [36] 0.026 s DCERPC Request: call_id: 3, Fragment: Single, opnum: 3, …
  p1->>p0: [38] 0.027 s DCERPC Response: call_id: 3, Fragment: Single, Ctx: 0 5c…
  p0->>p1: [40] 0.029 s DCERPC Request: call_id: 4, Fragment: Single, opnum: 5, …
  p1->>p0: [42] 0.030 s DCERPC Response: call_id: 4, Fragment: Single, Ctx: 0 5c…
  p0->>p1: [44] 0.032 s DCERPC Request: call_id: 5, Fragment: Single, opnum: 5, …
  p1->>p0: [46] 0.033 s DCERPC Response: call_id: 5, Fragment: Single, Ctx: 0 5c…
  p0->>p1: [48] 0.035 s DCERPC Request: call_id: 6, Fragment: Single, opnum: 1, …
  p1->>p0: [50] 0.036 s DCERPC Response: call_id: 6, Fragment: Single, Ctx: 0 5c…
  p0->>p1: [52] 0.038 s SMB2 Close Request File: Ctx_WinStation_API_service
  p1->>p0: [54] 0.039 s SMB2 Close Response
  p0->>p1: [56] 0.041 s SMB2 Tree Disconnect Request
  p1->>p0: [58] 0.042 s SMB2 Tree Disconnect Response
  p0->>p1: [60] 0.044 s SMB2 Session Logoff Request
  Note over p0,p1: 36 more frame(s) not drawn, 35 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044", "0.046"]
  y-axis "frames"
  bar [3, 3, 3, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 36
  "SMB2" : 18
  "DCERPC" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:66 bytes:10741
  ip                                     frames:66 bytes:10741
    tcp                                  frames:66 bytes:10741
      nbss                               frames:30 bytes:8797
        smb2                             frames:30 bytes:8797
          dcerpc                         frames:12 bytes:5824
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.31           <-> 10.26.3.40                32 6594 bytes      34 4147 bytes      66 10 kB         0.000000000         0.0475
```

Packets (first 40 of 66) (`tshark -n -r attack-legacy-sealed.pcap`):

```text
    1   0.000000   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.31 → 10.26.3.40   SMB2 166 Negotiate Protocol Request
    5   0.002500   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=1 Ack=113 Win=64240 Len=0
    6   0.003500   10.26.3.40 → 10.26.3.31   SMB2 228 Negotiate Protocol Response
    7   0.004000   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=113 Ack=175 Win=64240 Len=0
    8   0.005000   10.26.3.31 → 10.26.3.40   SMB2 178 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.005500   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=175 Ack=237 Win=64240 Len=0
   10   0.006499   10.26.3.40 → 10.26.3.31   SMB2 178 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   11   0.006999   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=237 Ack=299 Win=64240 Len=0
   12   0.007999   10.26.3.31 → 10.26.3.40   SMB2 210 Session Setup Request, NTLMSSP_AUTH, User: \
   13   0.008499   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=299 Ack=393 Win=64240 Len=0
   14   0.009499   10.26.3.40 → 10.26.3.31   SMB2 130 Session Setup Response
   15   0.009999   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=393 Ack=375 Win=64240 Len=0
   16   0.010999   10.26.3.31 → 10.26.3.40   SMB2 164 Tree Connect Request Tree: \\10.26.3.40\IPC$
   17   0.011499   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=375 Ack=503 Win=64240 Len=0
   18   0.012499   10.26.3.40 → 10.26.3.31   SMB2 138 Tree Connect Response
   19   0.012999   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=503 Ack=459 Win=64240 Len=0
   20   0.013999   10.26.3.31 → 10.26.3.40   SMB2 230 Create Request File: Ctx_WinStation_API_service
   21   0.014499   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=459 Ack=679 Win=64240 Len=0
   22   0.015499   10.26.3.40 → 10.26.3.31   SMB2 210 Create Response File: Ctx_WinStation_API_service
   23   0.015999   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=679 Ack=615 Win=64240 Len=0
   24   0.016999   10.26.3.31 → 10.26.3.40   DCERPC 266 Bind: call_id: 1, Fragment: Single, 1 context items: 5ca4a760-ebb1-11cf-8611-00a0245420ed V1.0 (32bit NDR), Unknown NTLMSSP message type
   25   0.017499   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=615 Ack=891 Win=64240 Len=0
   26   0.018499   10.26.3.40 → 10.26.3.31   SMB2 138 Write Response
   27   0.018999   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=891 Ack=699 Win=64240 Len=0
   28   0.019999   10.26.3.31 → 10.26.3.40   SMB2 171 Read Request Len:4280 Off:0 File: Ctx_WinStation_API_service
   29   0.020498   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=699 Ack=1008 Win=64240 Len=0
   30   0.021498   10.26.3.40 → 10.26.3.31   DCERPC 250 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance, Unknown NTLMSSP message type
   31   0.021998   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=1008 Ack=895 Win=64240 Len=0
   32   0.022998   10.26.3.31 → 10.26.3.40   DCERPC 258 Request: call_id: 2, Fragment: Single, opnum: 0, Ctx: 0 5ca4a760-ebb1-11cf-8611-00a0245420ed V1
   33   0.023498   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=895 Ack=1212 Win=64240 Len=0
   34   0.024498   10.26.3.40 → 10.26.3.31   DCERPC 250 Response: call_id: 2, Fragment: Single, Ctx: 0 5ca4a760-ebb1-11cf-8611-00a0245420ed V1
   35   0.024998   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=1212 Ack=1091 Win=64240 Len=0
   36   0.025998   10.26.3.31 → 10.26.3.40   DCERPC 274 Request: call_id: 3, Fragment: Single, opnum: 3, Ctx: 0 5ca4a760-ebb1-11cf-8611-00a0245420ed V1
   37   0.026498   10.26.3.40 → 10.26.3.31   TCP 54 445 → 50201 [ACK] Seq=1091 Ack=1432 Win=64240 Len=0
   38   0.027498   10.26.3.40 → 10.26.3.31   DCERPC 618 Response: call_id: 3, Fragment: Single, Ctx: 0 5ca4a760-ebb1-11cf-8611-00a0245420ed V1
   39   0.027998   10.26.3.31 → 10.26.3.40   TCP 54 50201 → 445 [ACK] Seq=1432 Ack=1655 Win=64240 Len=0
   40   0.028998   10.26.3.31 → 10.26.3.40   DCERPC 274 Request: call_id: 4, Fragment: Single, opnum: 5, Ctx: 0 5ca4a760-ebb1-11cf-8611-00a0245420ed V1
… 26 more
```

</details>

## Mechanism: Remote session enumeration (quser/qwinsta) over MS-TSTS named pipes (crafted) and benign SMB RPC

**Who is who:** client = 10.26.3.31 (admin workstation running quser/qwinsta); server = 10.26.3.40 (remote Windows host). Crafted traces: addresses are fixed by the generator.

quser /server:<host> and qwinsta /server:<host> call winsta.dll, which reaches the remote Terminal Services RPC interfaces over SMB named pipes; the generator writes SMB2 negotiate, NTLMSSP session setup with placeholder tokens, IPC$ tree connect, pipe CREATE, bind (WRITE/READ), calls (IOCTL FSCTL_PIPE_TRANSCEIVE) with zero stubs.

### In this trace

Crafted (synthetic) by `python3 gen_tsts.py attack-legacy-sealed` with wire.py frame builders: the same with RPC packet privacy (auth level 6) placeholder verifiers.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dcerpc.cn_bind_to_uuid == 5ca4a760-ebb1-11cf-8611-00a0245420ed", "min": 1, "claim": "LegacyApi bind"},
  {"filter": "dcerpc.pkt_type == 0 && dcerpc.opnum == 3", "min": 1, "claim": "RpcWinStationEnumerate"},
  {"filter": "dcerpc.auth_level == 6", "min": 2, "claim": "packet privacy"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 66 frames (1..5000)
- PASS 'dcerpc.cn_bind_to_uuid == 5ca4a760-ebb1-11cf-8611-00a0245420ed' matches 1 frame(s), expected 1..∞ [claim: LegacyApi bind]
- PASS 'dcerpc.pkt_type == 0 && dcerpc.opnum == 3' matches 1 frame(s), expected 1..∞ [claim: RpcWinStationEnumerate]
- PASS 'dcerpc.auth_level == 6' matches 12 frame(s), expected 2..∞ [claim: packet privacy]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack-legacy-sealed.pcap"]
  s1["gen_tsts.py in the tools container, no network"]
  s2[("out/attack-legacy-sealed.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/attack-legacy-sealed.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> attack-legacy-sealed.pcap --script gen_tsts.py -- attack-legacy-sealed`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_tsts.py`](../gen_tsts.py) | `e2de564dc162a8c3…` | same |
| [`wire.py`](../wire.py) | `4e5cb3f7612143fa…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091305.tsts_session_enum`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack-legacy-sealed.pcap --script gen_tsts.py -- attack-legacy-sealed` with the copy as `<lab-dir>`. It regenerates `out/attack-legacy-sealed.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_tsts.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `9c5150f939eb7ae5c592056f6300e4d5c91297425ae3c40192a3a6bdd94ecf33`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
