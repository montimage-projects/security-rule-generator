# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:30Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Srvsvc NetrShareEnum and wkssvc NetrWkstaGetInfo on the same server; both rules stay silent.

| | |
|---|---|
| Mission | remote session discovery with qwinsta/quser over MS-TSTS (legacy RpcWinStationEnumerate and LSM TermSrvEnumeration) on SMB2 named pipes, and benign net view / workstation RPC |
| Standards | [T1033](https://attack.mitre.org/techniques/T1033/) |
| Lab | `t1033-qwinsta` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:29Z |
| Frames | 70 (ether, pcap) |
| Duration | 0.069000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 9510 bytes |
| SHA-256 | `a1921a3d400ff2c33f0394681aa6beefa97a8f7bae638565281c661799c20a5d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.0.0.15`** talks to **Server `10.0.0.20`**. The trace is derived from `attack-legacy.pcap` (a crafted trace) and `attack-lsm.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are those traces' unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack-legacy.pcap, attack-lsm.pcap by gen.py: addresses from there"]
    n0["Client<br/>10.0.0.15"]
    n1["Server<br/>10.0.0.20"]
  end
  n0 -- "36 frames" --> n1
  n1 -- "34 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.0.0.15` | `02:00:00:00:00:0f` | — | 36 | 34 | `Roles:` line in mechanism.md |
| Server | `10.0.0.20` | `02:00:01:00:00:14` | — | 34 | 36 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** [MS-TSTS] section 1.9 Standards Assignments (LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed on \PIPE\Ctx_WinStation_API_service, TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 on \PIPE\LSM_API_service), RpcWinStationEnumerate opnum 3, RpcOpenEnum opnum 0 → gen.py writes the SMB2 session, pipe open, bind and requests

## What it contains

- **Protocol:** DCERPC over SMB2 named pipes, TCP 445
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092370, 1092371
- **Mission scope:** MS-TSTS session enumeration over SMB2 named pipes, for Suricata rules 1092370 and 1092371 (helpers 1092372, 1092373)
- **Requested:** 2026-12-05: suricata-G3 request → attack-legacy.pcap, attack-lsm.pcap, benign.pcap

### Exchange

30 of 70 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.0.0.15
  participant p1 as Server<br/>10.0.0.20
  p0->>p1: [1] 0.000 s TCP 50120 → 445 [SYN]
  p0->>p1: [4] 0.003 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.005 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.007 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.009 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [12] 0.011 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [14] 0.013 s SMB2 Session Setup Response
  p0->>p1: [16] 0.015 s SMB2 Tree Connect Request Tree: \\10.0.0.20\IPC$
  p1-->>p0: [18] 0.017 s SMB2 Tree Connect Response
  p0->>p1: [20] 0.019 s SMB2 Create Request File: srvsvc
  p1-->>p0: [22] 0.021 s SMB2 Create Response File: srvsvc
  p0->>p1: [24] 0.023 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [26] 0.025 s SMB2 Write Response
  p0->>p1: [28] 0.027 s SMB2 Read Request Len:4280 Off:0 File: srvsvc
  p1-->>p0: [30] 0.029 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [32] 0.031 s SRVSVC NetShareEnumAll request
  p1-->>p0: [34] 0.033 s SRVSVC NetShareEnumAll response[Long frame (16 bytes)]
  p0->>p1: [36] 0.035 s SMB2 Close Request File: srvsvc
  p1-->>p0: [38] 0.037 s SMB2 Close Response
  p0->>p1: [40] 0.039 s SMB2 Create Request File: wkssvc
  p1-->>p0: [42] 0.041 s SMB2 Create Response File: wkssvc
  p0->>p1: [44] 0.043 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [46] 0.045 s SMB2 Write Response
  p0->>p1: [48] 0.047 s SMB2 Read Request Len:4280 Off:0 File: wkssvc
  p1-->>p0: [50] 0.049 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [52] 0.051 s WKSSVC NetWkstaGetInfo request Level:12[Long frame (28 b…
  p1-->>p0: [54] 0.053 s WKSSVC NetWkstaGetInfo response[Long frame (32 bytes)]
  p0->>p1: [56] 0.055 s SMB2 Close Request File: wkssvc
  p1-->>p0: [58] 0.057 s SMB2 Close Response
  p0->>p1: [60] 0.059 s SMB2 Tree Disconnect Request
  Note over p0,p1: 40 more frame(s) not drawn, 37 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065"]
  y-axis "frames"
  bar [5, 5, 6, 4, 5, 6, 4, 5, 6, 4, 6, 5, 4, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 38
  "SMB2" : 24
  "DCERPC" : 4
  "SRVSVC" : 2
  "WKSSVC" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:70 bytes:8366
  ip                                     frames:70 bytes:8366
    tcp                                  frames:70 bytes:8366
      nbss                               frames:32 bytes:6086
        smb2                             frames:32 bytes:6086
          dcerpc                         frames:8 bytes:1872
            srvsvc                       frames:2 bytes:496
            wkssvc                       frames:2 bytes:480
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.20                 34 4002 bytes      36 4364 bytes      70 8366 bytes     0.000000000         0.0690
```

Packets (first 40 of 70) (`tshark -n -r benign.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.20    SMB2 166 Negotiate Protocol Request
    5   0.004000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=1 Ack=113 Win=65535 Len=0
    6   0.005000    10.0.0.20 → 10.0.0.15    SMB2 220 Negotiate Protocol Response
    7   0.006000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=113 Ack=167 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.20    SMB2 220 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.008000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=167 Ack=279 Win=65535 Len=0
   10   0.009000    10.0.0.20 → 10.0.0.15    SMB2 233 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   11   0.010000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=279 Ack=346 Win=65535 Len=0
   12   0.011000    10.0.0.15 → 10.0.0.20    SMB2 358 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   13   0.012000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=346 Ack=583 Win=65535 Len=0
   14   0.013000    10.0.0.20 → 10.0.0.15    SMB2 139 Session Setup Response
   15   0.014000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=583 Ack=431 Win=65535 Len=0
   16   0.015000    10.0.0.15 → 10.0.0.20    SMB2 162 Tree Connect Request Tree: \\10.0.0.20\IPC$
   17   0.016000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=431 Ack=691 Win=65535 Len=0
   18   0.017000    10.0.0.20 → 10.0.0.15    SMB2 138 Tree Connect Response
   19   0.018000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=691 Ack=515 Win=65535 Len=0
   20   0.019000    10.0.0.15 → 10.0.0.20    SMB2 190 Create Request File: srvsvc
   21   0.020000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=515 Ack=827 Win=65535 Len=0
   22   0.021000    10.0.0.20 → 10.0.0.15    SMB2 210 Create Response File: srvsvc
   23   0.022000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=827 Ack=671 Win=65535 Len=0
   24   0.023000    10.0.0.15 → 10.0.0.20    DCERPC 242 Bind: call_id: 1, Fragment: Single, 1 context items: SRVSVC V3.0 (32bit NDR)
   25   0.024000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=671 Ack=1015 Win=65535 Len=0
   26   0.025000    10.0.0.20 → 10.0.0.15    SMB2 138 Write Response
   27   0.026000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=1015 Ack=755 Win=65535 Len=0
   28   0.027000    10.0.0.15 → 10.0.0.20    SMB2 171 Read Request Len:4280 Off:0 File: srvsvc
   29   0.028000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=755 Ack=1132 Win=65535 Len=0
   30   0.029000    10.0.0.20 → 10.0.0.15    DCERPC 206 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
   31   0.030000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=1132 Ack=907 Win=65535 Len=0
   32   0.031000    10.0.0.15 → 10.0.0.20    SRVSVC 262 NetShareEnumAll request
   33   0.032000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=907 Ack=1340 Win=65535 Len=0
   34   0.033000    10.0.0.20 → 10.0.0.15    SRVSVC 234 NetShareEnumAll response[Long frame (16 bytes)]
   35   0.034000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=1340 Ack=1087 Win=65535 Len=0
   36   0.035000    10.0.0.15 → 10.0.0.20    SMB2 146 Close Request File: srvsvc
   37   0.036000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50120 [ACK] Seq=1087 Ack=1432 Win=65535 Len=0
   38   0.037000    10.0.0.20 → 10.0.0.15    SMB2 182 Close Response
   39   0.038000    10.0.0.15 → 10.0.0.20    TCP 60 50120 → 445 [ACK] Seq=1432 Ack=1215 Win=65535 Len=0
   40   0.039000    10.0.0.15 → 10.0.0.20    SMB2 190 Create Request File: wkssvc
… 30 more
```

</details>

## Mechanism: qwinsta / quser remote session enumeration (MS-TSTS)

**Who is who:** the attacker is 10.0.0.15 running qwinsta /server; the victim is 10.0.0.20, a Remote Desktop host. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (qwinsta)
  participant V as 10.0.0.20 (RDS host)
  A->>V: SMB2 session, tree IPC$
  A->>V: CREATE \PIPE\Ctx_WinStation_API_service
  A->>V: bind 5ca4a760 (LegacyApi)
  A->>V: RpcWinStationEnumerate (opnum 3)
  V-->>A: session list
```

qwinsta and quser list the sessions of a remote host through the Terminal Services runtime RPC interfaces ([MS-TSTS]): the legacy WinStation interface on \PIPE\Ctx_WinStation_API_service (RpcWinStationEnumerate) or the LSM enumeration interface on \PIPE\LSM_API_service (RpcOpenEnum, RpcGetEnumResult). The bind carries the interface UUID and each request its opnum in clear. Suricata 7.0.17 parses DCERPC inside SMB only for a fixed list of pipe names that excludes these two, so the rules match the bind and request bytes in the SMB stream.

### In this trace

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant V as 10.0.0.20
  C->>V: srvsvc NetrShareEnum, wkssvc NetrWkstaGetInfo
```

Both rules stay silent. Synthetic (crafted).

### References

- [T1033](https://attack.mitre.org/techniques/T1033/) — System Owner/User Discovery
- [MS-TSTS Standards Assignments](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/4f5ff568-2887-4c50-8b36-38bb85170b58) — interface UUIDs and pipes
- [MS-TSTS RpcWinStationEnumerate (Opnum 3)](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/fa654a9c-a67f-4e58-9fa7-5dd0ae6305a1)
- [MS-TSTS TermSrvEnumeration](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/635a479c-7213-426f-b6be-ffbe381c6302) — RpcOpenEnum opnum 0
- [qwinsta](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/qwinsta) — command reference

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dcerpc.cn_bind_to_uuid == 4b324fc8-1670-01d3-1278-5a47bf6ee188", "min": 1, "claim": "srvsvc bind (net view)"},
  {"filter": "dcerpc.cn_bind_to_uuid == 5ca4a760-ebb1-11cf-8611-00a0245420ed || dcerpc.cn_bind_to_uuid == 88143fd0-c28d-4b2b-8fef-8d882f6a9390", "max": 0, "claim": "no MS-TSTS interface"},
  {"filter": "smb2", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 70 frames (1..10000)
- PASS 'dcerpc.cn_bind_to_uuid == 4b324fc8-1670-01d3-1278-5a47bf6ee188' matches 1 frame(s), expected 1..∞ [claim: srvsvc bind (net view)]
- PASS 'dcerpc.cn_bind_to_uuid == 5ca4a760-ebb1-11cf-8611-00a0245420ed || dcerpc.cn_bind_to_uuid == 88143fd0-c28d-4b2b-8fef-8d882f6a9390' matches 0 frame(s), expected 0..0 [claim: no MS-TSTS interface]
- PASS 'smb2' matches 32 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- **Command:** `cyberlab craft <lab> benign.pcap --script gen.py -- benign.pcap@t1033`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack-legacy.pcap` `299873dee70e0a1404ef65e8e6fa62ce7fc3c9b60ff0d98c8927bebdde90c9f2`
- `attack-lsm.pcap` `5cdb069ca13bd09f87b657172f296dc69ceddf0f41012287834d7e1a03cab615`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1033-qwinsta`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen.py -- benign.pcap@t1033` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `a1921a3d400ff2c33f0394681aa6beefa97a8f7bae638565281c661799c20a5d`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
