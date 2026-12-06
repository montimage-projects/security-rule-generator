# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:33Z; regenerate with: cyberlab doc <lab> attack.pcap -->

PsExec default: ADMIN$ write of PSEXESVC.exe, svcctl OpenSCManagerW, CreateServiceW("PSEXESVC"), StartServiceW, PSEXESVC control and std pipes; rules 1092350 and 1092351 fire.

| | |
|---|---|
| Mission | Sysinternals PsExec remote service execution over SMB2 (PSEXESVC.exe copy to ADMIN$, svcctl RCreateServiceW/RStartServiceW, PSEXESVC pipes), and a benign remote service query |
| Standards | [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) |
| Lab | `t1569-psexec` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:31Z |
| Frames | 114 (ether, pcap) |
| Duration | 0.113000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 16337 bytes |
| SHA-256 | `77163eddee2d2cd24aad514a5f66c8303ad3abdb970b5f291992762e89fa59a4` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `10.0.0.15`** attacks **Victim `10.0.0.20`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Attacker<br/>10.0.0.15"]
    n1["Victim<br/>10.0.0.20"]
  end
  n0 -- "58 frames" --> n1
  n1 -- "56 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `10.0.0.15` | `02:00:00:00:00:0f` | — | 58 | 56 | `Roles:` line in mechanism.md |
| Victim | `10.0.0.20` | `02:00:01:00:00:14` | — | 56 | 58 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | System Services: Service Execution (attack.mitre.org) |
| ATT&CK technique | [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | SMB/Windows Admin Shares (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** MS-SCMR (367abb81-9844-35f1-ad32-98f038001003 v2.0 on \PIPE\svcctl, ROpenSCManagerW 15, RCreateServiceW 12, RStartServiceW 19; Stamus lateral ruleset, ET Open svcctl rules) and the PsExec artefacts described by Hack The Box (service PSEXESVC, %SystemRoot%\PSEXESVC.exe, PSEXESVC-<host>-<pid>-stdin/stdout/stderr pipes) → gen.py writes the sequence

## What it contains

- **Protocol:** SMB2 and DCERPC over the svcctl named pipe, TCP 445
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092350, 1092351
- **Mission scope:** remote service creation and PsExec artefacts over SMB2, for Suricata rules 1092350 and 1092351
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

30 of 114 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>10.0.0.15
  participant p1 as Victim<br/>10.0.0.20
  p0->>p1: [1] 0.000 s TCP 50130 → 445 [SYN]
  p0->>p1: [4] 0.003 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.005 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.007 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.009 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [12] 0.011 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [14] 0.013 s SMB2 Session Setup Response
  p0->>p1: [16] 0.015 s SMB2 Tree Connect Request Tree: \\10.0.0.20\ADMIN$
  p1-->>p0: [18] 0.017 s SMB2 Tree Connect Response
  p0->>p1: [20] 0.019 s SMB2 Create Request File: PSEXESVC.exe
  p1-->>p0: [22] 0.021 s SMB2 Create Response File: PSEXESVC.exe
  p0->>p1: [24] 0.023 s SMB2 Write Request Len:512 Off:0 File: PSEXESVC.exe
  p1-->>p0: [26] 0.025 s SMB2 Write Response
  p0->>p1: [28] 0.027 s SMB2 Close Request File: PSEXESVC.exe
  p1-->>p0: [30] 0.029 s SMB2 Close Response
  p0->>p1: [32] 0.031 s SMB2 Tree Disconnect Request
  p1-->>p0: [34] 0.033 s SMB2 Tree Disconnect Response
  p0->>p1: [36] 0.035 s SMB2 Tree Connect Request Tree: \\10.0.0.20\IPC$
  p1-->>p0: [38] 0.037 s SMB2 Tree Connect Response
  p0->>p1: [40] 0.039 s SMB2 Create Request File: svcctl
  p1-->>p0: [42] 0.041 s SMB2 Create Response File: svcctl
  p0->>p1: [44] 0.043 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [46] 0.045 s SMB2 Write Response
  p0->>p1: [48] 0.047 s SMB2 Read Request Len:4280 Off:0 File: svcctl
  p1-->>p0: [50] 0.049 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [52] 0.051 s SVCCTL OpenSCManagerW request
  p1-->>p0: [54] 0.053 s SVCCTL OpenSCManagerW response
  p0->>p1: [56] 0.055 s SVCCTL CreateServiceW request[Malformed Packet]
  p1-->>p0: [58] 0.057 s SVCCTL CreateServiceW response
  p0->>p1: [60] 0.059 s SVCCTL StartServiceW request
  Note over p0,p1: 84 more frame(s) not drawn, 59 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085", "0.09", "0.095", "0.1", "0.105", "0.11"]
  y-axis "frames"
  bar [5, 5, 6, 4, 5, 6, 4, 5, 6, 4, 6, 5, 4, 5, 6, 4, 5, 6, 5, 4, 6, 5, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 60
  "SMB2" : 44
  "SVCCTL" : 8
  "DCERPC" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:114 bytes:14489
  ip                                     frames:114 bytes:14489
    tcp                                  frames:114 bytes:14489
      nbss                               frames:54 bytes:10889
        smb2                             frames:54 bytes:10889
          data                           frames:5 bytes:1618
          dcerpc                         frames:10 bytes:2392
            svcctl                       frames:8 bytes:1944
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.20                 56 6500 bytes      58 7989 bytes     114 14 kB         0.000000000         0.1130
```

Packets (first 40 of 114) (`tshark -n -r attack.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.20    SMB2 166 Negotiate Protocol Request
    5   0.004000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=1 Ack=113 Win=65535 Len=0
    6   0.005000    10.0.0.20 → 10.0.0.15    SMB2 220 Negotiate Protocol Response
    7   0.006000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=113 Ack=167 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.20    SMB2 220 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.008000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=167 Ack=279 Win=65535 Len=0
   10   0.009000    10.0.0.20 → 10.0.0.15    SMB2 233 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   11   0.010000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=279 Ack=346 Win=65535 Len=0
   12   0.011000    10.0.0.15 → 10.0.0.20    SMB2 358 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   13   0.012000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=346 Ack=583 Win=65535 Len=0
   14   0.013000    10.0.0.20 → 10.0.0.15    SMB2 139 Session Setup Response
   15   0.014000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=583 Ack=431 Win=65535 Len=0
   16   0.015000    10.0.0.15 → 10.0.0.20    SMB2 166 Tree Connect Request Tree: \\10.0.0.20\ADMIN$
   17   0.016000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=431 Ack=695 Win=65535 Len=0
   18   0.017000    10.0.0.20 → 10.0.0.15    SMB2 138 Tree Connect Response
   19   0.018000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=695 Ack=515 Win=65535 Len=0
   20   0.019000    10.0.0.15 → 10.0.0.20    SMB2 202 Create Request File: PSEXESVC.exe
   21   0.020000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=515 Ack=843 Win=65535 Len=0
   22   0.021000    10.0.0.20 → 10.0.0.15    SMB2 210 Create Response File: PSEXESVC.exe
   23   0.022000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=843 Ack=671 Win=65535 Len=0
   24   0.023000    10.0.0.15 → 10.0.0.20    SMB2 682 Write Request Len:512 Off:0 File: PSEXESVC.exe
   25   0.024000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=671 Ack=1471 Win=65535 Len=0
   26   0.025000    10.0.0.20 → 10.0.0.15    SMB2 138 Write Response
   27   0.026000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=1471 Ack=755 Win=65535 Len=0
   28   0.027000    10.0.0.15 → 10.0.0.20    SMB2 146 Close Request File: PSEXESVC.exe
   29   0.028000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=755 Ack=1563 Win=65535 Len=0
   30   0.029000    10.0.0.20 → 10.0.0.15    SMB2 182 Close Response
   31   0.030000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=1563 Ack=883 Win=65535 Len=0
   32   0.031000    10.0.0.15 → 10.0.0.20    SMB2 126 Tree Disconnect Request
   33   0.032000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=883 Ack=1635 Win=65535 Len=0
   34   0.033000    10.0.0.20 → 10.0.0.15    SMB2 126 Tree Disconnect Response
   35   0.034000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=1635 Ack=955 Win=65535 Len=0
   36   0.035000    10.0.0.15 → 10.0.0.20    SMB2 162 Tree Connect Request Tree: \\10.0.0.20\IPC$
   37   0.036000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50130 [ACK] Seq=955 Ack=1743 Win=65535 Len=0
   38   0.037000    10.0.0.20 → 10.0.0.15    SMB2 138 Tree Connect Response
   39   0.038000    10.0.0.15 → 10.0.0.20    TCP 60 50130 → 445 [ACK] Seq=1743 Ack=1039 Win=65535 Len=0
   40   0.039000    10.0.0.15 → 10.0.0.20    SMB2 190 Create Request File: svcctl
… 74 more
```

</details>

## Mechanism: PsExec service execution (MS-SCMR RCreateServiceW)

**Who is who:** the attacker is 10.0.0.15 running PsExec; the victim is 10.0.0.20, the remote Windows host. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (PsExec)
  participant V as 10.0.0.20 (target)
  A->>V: tree ADMIN$, CREATE+WRITE PSEXESVC.exe
  A->>V: tree IPC$, svcctl bind
  A->>V: ROpenSCManagerW, RCreateServiceW(PSEXESVC), RStartServiceW
  A->>V: CREATE pipes PSEXESVC, PSEXESVC-WS01-4242-stdin/stdout/stderr
```

PsExec copies its service binary to ADMIN$, creates and starts a service through the Service Control Manager RPC interface (MS-SCMR on \PIPE\svcctl), then talks to the service over named pipes whose names start with PSEXESVC. A detector keys on RCreateServiceW over svcctl (any remote service creation, rule 1092350) and on the PSEXESVC name in SMB file and pipe opens (the default PsExec artefact, rule 1092351).

### In this trace

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant V as 10.0.0.20
  A->>V: PSEXESVC.exe copy, svcctl 15, 12, 19, 0, PSEXESVC pipes
```

Rules 1092350 and 1092351 fire. Synthetic (crafted).

### References

- [T1569.002](https://attack.mitre.org/techniques/T1569/002/) — Service Execution
- [T1021.002](https://attack.mitre.org/techniques/T1021/002/) — SMB/Windows Admin Shares
- [Stamus Networks lateral movement ruleset](https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz) — svcctl UUID, RCreateServiceW opnum 12
- [Hack The Box: detecting PsExec](https://hackthebox.com/blog/how-to-detect-psexec-and-lateral-movements) — PSEXESVC service, binary path and pipes

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb2.tree contains \"ADMIN$\"", "min": 1, "claim": "ADMIN$ share"},
  {"filter": "smb2.filename contains \"PSEXESVC\"", "min": 5, "claim": "PSEXESVC.exe copy and PSEXESVC control/stdin/stdout/stderr pipes"},
  {"filter": "dcerpc.cn_bind_to_uuid == 367abb81-9844-35f1-ad32-98f038001003", "min": 1, "claim": "MS-SCMR svcctl bind"},
  {"filter": "dcerpc.pkt_type == 0 && dcerpc.opnum == 12", "min": 1, "claim": "RCreateServiceW (opnum 12)"},
  {"filter": "smb2", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 114 frames (1..10000)
- PASS 'smb2.tree contains "ADMIN$"' matches 9 frame(s), expected 1..∞ [claim: ADMIN$ share]
- PASS 'smb2.filename contains "PSEXESVC"' matches 5 frame(s), expected 5..∞ [claim: PSEXESVC.exe copy and PSEXESVC control/stdin/stdout/stderr pipes]
- PASS 'dcerpc.cn_bind_to_uuid == 367abb81-9844-35f1-ad32-98f038001003' matches 1 frame(s), expected 1..∞ [claim: MS-SCMR svcctl bind]
- PASS 'dcerpc.pkt_type == 0 && dcerpc.opnum == 12' matches 1 frame(s), expected 1..∞ [claim: RCreateServiceW (opnum 12)]
- PASS 'smb2' matches 54 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/attack.pcap")]
  s3["verify against expect.json: 7 checks, PASS"]
  s4["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- **Command:** `cyberlab craft <lab> attack.pcap --script gen.py -- attack.pcap@t1569`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1569-psexec`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack.pcap --script gen.py -- attack.pcap@t1569` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `77163eddee2d2cd24aad514a5f66c8303ad3abdb970b5f291992762e89fa59a4`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
