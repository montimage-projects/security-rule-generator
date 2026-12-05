# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:32Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Svcctl OpenSCManagerW, EnumServicesStatusW, OpenServiceW, QueryServiceStatus, CloseServiceHandle, then a document copy to C$ (mode benign).

| | |
|---|---|
| Mission | PsExec-style remote service creation over SMB2 (crafted) and benign service listing |
| Standards | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) |
| Lab | `1091310.psexec_service` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:50:59Z |
| Frames | 87 (ether, pcap) |
| Duration | 0.063495 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 13705 bytes |
| SHA-256 | `e772fb6c640a7d3bd67512cb0d231e5ac01ba0599ea7b3f63397c27f48523348` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.33`** talks to **Server `10.26.3.41`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.33"]
    n1["Server<br/>10.26.3.41"]
  end
  n0 -- "44 frames" --> n1
  n1 -- "43 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.33` | `02:00:00:00:00:01` | — | 44 | 43 | `Roles:` line in mechanism.md |
| Server | `10.26.3.41` | `02:00:00:00:00:02` | — | 43 | 44 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | System Services: Service Execution (attack.mitre.org/techniques/T1569/002/, fetched 2026-12-05) |
| Other | — | MS-SCMR via impacket scmr.py (367abb81-9844-35f1-ad32-98f038001003 v2.0: ROpenSCManagerW 15, RCreateServiceW 12, RStartServiceW 19, REnumServicesStatusW 14, ROpenServiceW 16, RQueryServiceStatus 6) |
| Other | — | ET Open sid 2010781 (PSEXESVC in SMB) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** PsExec copies PSEXESVC.exe to ADMIN$, creates and starts service PSEXESVC through svcctl, then opens its \\PSEXESVC and -stdin/-stdout/-stderr pipes (impacket psexec.py/serviceinstall.py follow the same pattern with RemCom); the copied binary is an inert 512-byte placeholder ("MZ" + zeros)

## What it contains

- **Protocol:** SMB2 on TCP 445: ADMIN$ file copy, \\pipe\\svcctl (MS-SCMR)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091310, 1091311
- **Mission scope:** crafted (synthetic) traces for Snort 3 rule(s) 1091310, 1091311 (issue #91 batch 2, group G3, T1569.002)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, attack-renamed.pcap, attack-sealed.pcap, benign.pcap

### Exchange

30 of 87 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.33
  participant p1 as Server<br/>10.26.3.41
  p0->>p1: [1] 0.000 s TCP 50301 → 445 [SYN]
  p0->>p1: [4] 0.002 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.004 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.005 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.006 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [12] 0.008 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: \
  p1-->>p0: [14] 0.009 s SMB2 Session Setup Response
  p0->>p1: [16] 0.011 s SMB2 Tree Connect Request Tree: \\10.26.3.41\IPC$
  p1-->>p0: [18] 0.012 s SMB2 Tree Connect Response
  p0->>p1: [20] 0.014 s SMB2 Create Request File: svcctl
  p1-->>p0: [22] 0.015 s SMB2 Create Response File: svcctl
  p0->>p1: [24] 0.017 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [26] 0.018 s SMB2 Write Response
  p0->>p1: [28] 0.020 s SMB2 Read Request Len:4280 Off:0 File: svcctl
  p1-->>p0: [30] 0.021 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [32] 0.023 s SVCCTL OpenSCManagerW request[Long frame (28 bytes)]
  p1-->>p0: [34] 0.024 s SVCCTL OpenSCManagerW response
  p0->>p1: [36] 0.026 s SVCCTL EnumServicesStatusW request[Long frame (4 bytes)]
  p1-->>p0: [38] 0.027 s TCP Session message
  p1-->>p0: [39] 0.028 s SVCCTL EnumServicesStatusW response[Long frame (1980 byt…
  p0->>p1: [41] 0.030 s SVCCTL OpenServiceW request[Malformed Packet]
  p1-->>p0: [43] 0.031 s SVCCTL OpenServiceW response
  p0->>p1: [45] 0.033 s SVCCTL QueryServiceStatus request
  p1-->>p0: [47] 0.034 s SVCCTL QueryServiceStatus response
  p0->>p1: [49] 0.036 s SVCCTL CloseServiceHandle request
  p1-->>p0: [51] 0.037 s SVCCTL CloseServiceHandle response
  p0->>p1: [53] 0.039 s SMB2 Close Request File: svcctl
  p1-->>p0: [55] 0.040 s SMB2 Close Response
  p0->>p1: [57] 0.042 s SMB2 Tree Disconnect Request
  p1-->>p0: [59] 0.043 s SMB2 Tree Disconnect Response
  Note over p0,p1: 57 more frame(s) not drawn, 45 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06"]
  y-axis "frames"
  bar [7, 8, 6, 7, 7, 6, 7, 6, 7, 7, 6, 7, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 47
  "SMB2" : 28
  "SVCCTL" : 10
  "DCERPC" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:87 bytes:12289
  ip                                     frames:87 bytes:12289
    tcp                                  frames:87 bytes:12289
      nbss                               frames:40 bytes:8303
        smb2                             frames:40 bytes:8303
          dcerpc                         frames:12 bytes:3236
            svcctl                       frames:10 bytes:2788
          data                           frames:1 bytes:682
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.33           <-> 10.26.3.41                43 6772 bytes      44 5517 bytes      87 12 kB         0.000000000         0.0635
```

Packets (first 40 of 87) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.33 → 10.26.3.41   SMB2 166 Negotiate Protocol Request
    5   0.002500   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=1 Ack=113 Win=64240 Len=0
    6   0.003500   10.26.3.41 → 10.26.3.33   SMB2 228 Negotiate Protocol Response
    7   0.004000   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=113 Ack=175 Win=64240 Len=0
    8   0.005000   10.26.3.33 → 10.26.3.41   SMB2 178 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.005500   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=175 Ack=237 Win=64240 Len=0
   10   0.006499   10.26.3.41 → 10.26.3.33   SMB2 178 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   11   0.006999   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=237 Ack=299 Win=64240 Len=0
   12   0.007999   10.26.3.33 → 10.26.3.41   SMB2 210 Session Setup Request, NTLMSSP_AUTH, User: \
   13   0.008499   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=299 Ack=393 Win=64240 Len=0
   14   0.009499   10.26.3.41 → 10.26.3.33   SMB2 130 Session Setup Response
   15   0.009999   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=393 Ack=375 Win=64240 Len=0
   16   0.010999   10.26.3.33 → 10.26.3.41   SMB2 164 Tree Connect Request Tree: \\10.26.3.41\IPC$
   17   0.011499   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=375 Ack=503 Win=64240 Len=0
   18   0.012499   10.26.3.41 → 10.26.3.33   SMB2 138 Tree Connect Response
   19   0.012999   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=503 Ack=459 Win=64240 Len=0
   20   0.013999   10.26.3.33 → 10.26.3.41   SMB2 190 Create Request File: svcctl
   21   0.014499   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=459 Ack=639 Win=64240 Len=0
   22   0.015499   10.26.3.41 → 10.26.3.33   SMB2 210 Create Response File: svcctl
   23   0.015999   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=639 Ack=615 Win=64240 Len=0
   24   0.016999   10.26.3.33 → 10.26.3.41   DCERPC 242 Bind: call_id: 1, Fragment: Single, 1 context items: SVCCTL V2.0 (32bit NDR)
   25   0.017499   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=615 Ack=827 Win=64240 Len=0
   26   0.018499   10.26.3.41 → 10.26.3.33   SMB2 138 Write Response
   27   0.018999   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=827 Ack=699 Win=64240 Len=0
   28   0.019999   10.26.3.33 → 10.26.3.41   SMB2 171 Read Request Len:4280 Off:0 File: svcctl
   29   0.020498   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=699 Ack=944 Win=64240 Len=0
   30   0.021498   10.26.3.41 → 10.26.3.33   DCERPC 206 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
   31   0.021998   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=944 Ack=851 Win=64240 Len=0
   32   0.022998   10.26.3.33 → 10.26.3.41   SVCCTL 242 OpenSCManagerW request[Long frame (28 bytes)]
   33   0.023498   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=851 Ack=1132 Win=64240 Len=0
   34   0.024498   10.26.3.41 → 10.26.3.33   SVCCTL 218 OpenSCManagerW response
   35   0.024998   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=1132 Ack=1015 Win=64240 Len=0
   36   0.025998   10.26.3.33 → 10.26.3.41   SVCCTL 242 EnumServicesStatusW request[Long frame (4 bytes)]
   37   0.026498   10.26.3.41 → 10.26.3.33   TCP 54 445 → 50301 [ACK] Seq=1015 Ack=1320 Win=64240 Len=0
   38   0.027498   10.26.3.41 → 10.26.3.33   TCP 1502 Session message [TCP segment of a reassembled PDU]
   39   0.028498   10.26.3.41 → 10.26.3.33   SVCCTL 746 EnumServicesStatusW response[Long frame (1980 bytes)]
   40   0.028998   10.26.3.33 → 10.26.3.41   TCP 54 50301 → 445 [ACK] Seq=1320 Ack=3155 Win=64240 Len=0
… 47 more
```

</details>

## Mechanism: PsExec-style remote service creation over SMB2 (crafted) and benign service listing

**Who is who:** client = 10.26.3.33 (operator host running PsExec); server = 10.26.3.41 (target Windows host). Crafted traces: addresses are fixed by the generator.

PsExec copies PSEXESVC.exe to ADMIN$, creates and starts service PSEXESVC through svcctl, then opens its \\PSEXESVC and -stdin/-stdout/-stderr pipes (impacket psexec.py/serviceinstall.py follow the same pattern with RemCom); the copied binary is an inert 512-byte placeholder ("MZ" + zeros).

### In this trace

Crafted (synthetic) by `python3 gen_psexec.py benign` with wire.py frame builders: svcctl OpenSCManagerW, EnumServicesStatusW, OpenServiceW, QueryServiceStatus, CloseServiceHandle, then a document copy to C$.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dcerpc.cn_bind_to_uuid == 367abb81-9844-35f1-ad32-98f038001003", "min": 1, "claim": "svcctl bind"},
  {"filter": "dcerpc.pkt_type == 0 && dcerpc.opnum == 14", "min": 1, "claim": "EnumServicesStatusW"},
  {"filter": "dcerpc.pkt_type == 0 && dcerpc.opnum == 12", "max": 0, "claim": "no service created"},
  {"filter": "smb2.filename contains \"PSEXESVC\"", "max": 0, "claim": "no PsExec names"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 87 frames (1..5000)
- PASS 'dcerpc.cn_bind_to_uuid == 367abb81-9844-35f1-ad32-98f038001003' matches 1 frame(s), expected 1..∞ [claim: svcctl bind]
- PASS 'dcerpc.pkt_type == 0 && dcerpc.opnum == 14' matches 1 frame(s), expected 1..∞ [claim: EnumServicesStatusW]
- PASS 'dcerpc.pkt_type == 0 && dcerpc.opnum == 12' matches 0 frame(s), expected 0..0 [claim: no service created]
- PASS 'smb2.filename contains "PSEXESVC"' matches 0 frame(s), expected 0..0 [claim: no PsExec names]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen_psexec.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 6 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> benign.pcap --script gen_psexec.py -- benign`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_psexec.py`](../gen_psexec.py) | `73bfa5330bbda3ad…` | same |
| [`wire.py`](../wire.py) | `4e5cb3f7612143fa…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091310.psexec_service`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen_psexec.py -- benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_psexec.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `e772fb6c640a7d3bd67512cb0d231e5ac01ba0599ea7b3f63397c27f48523348`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
