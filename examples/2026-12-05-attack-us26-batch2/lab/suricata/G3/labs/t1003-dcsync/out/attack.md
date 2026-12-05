# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:20Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Lsadump::dcsync: EPM ept_map on 135, drsuapi bind with NTLMSSP auth, AUTH3, DRSBind, DRSDomainControllerInfo, DRSCrackNames, 2 x DRSGetNCChanges, DRSUnbind; rule 1092360 fires.

| | |
|---|---|
| Mission | DCSync (mimikatz lsadump::dcsync) over MS-DRSR: endpoint-mapper lookup, drsuapi bind with packet privacy and IDL_DRSGetNCChanges requests, and a benign drsuapi name translation |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) |
| Lab | `t1003-dcsync` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:19Z |
| Frames | 50 (ether, pcap) |
| Duration | 0.049000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 6622 bytes |
| SHA-256 | `ad8678f3f0ada73560d70c34b5327cddb8ca445b7c9a58647492b49fc095705f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `10.0.0.15`** attacks **Victim `10.0.0.10`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Attacker<br/>10.0.0.15"]
    n1["Victim<br/>10.0.0.10"]
  end
  n0 -- "27 frames" --> n1
  n1 -- "23 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `10.0.0.15` | `02:00:00:00:00:0f` | — | 27 | 23 | `Roles:` line in mechanism.md |
| Victim | `10.0.0.10` | `02:00:01:00:00:0a` | — | 23 | 27 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | OS Credential Dumping: DCSync (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** MS-DRSR interface e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0, IDL_DRSBind opnum 0, IDL_DRSGetNCChanges opnum 3 (Stamus Networks lateral ruleset, MS-DRSR write-up at blogs.redwan.work) → gen.py writes the header sequence with opaque (privacy) stubs

## What it contains

- **Protocol:** DCERPC over TCP 135 (endpoint mapper) and a dynamic TCP port (49667)
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092360 (helper 1092361)
- **Mission scope:** MS-DRSR drsuapi replication requests from a non-DC client (DCSync), for Suricata rule 1092360 (helper 1092361)
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

21 of 50 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>10.0.0.15
  participant p1 as Victim<br/>10.0.0.10
  p0->>p1: [1] 0.000 s TCP 50110 → 135 [SYN]
  p0->>p1: [4] 0.003 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context item…
  p1-->>p0: [6] 0.005 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit: …
  p0->>p1: [8] 0.007 s EPM Map request[Long frame (44 bytes)]
  p1-->>p0: [10] 0.009 s EPM Map response[Long frame (12 bytes)]
  p0->>p1: [15] 0.014 s TCP 50111 → 49667 [SYN]
  p0->>p1: [18] 0.017 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [20] 0.019 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [22] 0.021 s DCERPC AUTH3: call_id: 1, Fragment: Single, NTLMSSP_AUTH…
  p0->>p1: [24] 0.023 s DRSUAPI DsBind request
  p1-->>p0: [26] 0.025 s DRSUAPI DsBind response
  p0->>p1: [28] 0.027 s DRSUAPI DsGetDomainControllerInfo request
  p1-->>p0: [30] 0.029 s DRSUAPI DsGetDomainControllerInfo response
  p0->>p1: [32] 0.031 s DRSUAPI DsCrackNames request
  p1-->>p0: [34] 0.033 s DRSUAPI DsCrackNames response
  p0->>p1: [36] 0.035 s DRSUAPI DsGetNCChanges request
  p1-->>p0: [38] 0.037 s DRSUAPI DsGetNCChanges response
  p0->>p1: [40] 0.039 s DRSUAPI DsGetNCChanges request
  p1-->>p0: [42] 0.041 s DRSUAPI DsGetNCChanges response
  p0->>p1: [44] 0.043 s DRSUAPI DsUnbind request
  p1-->>p0: [46] 0.045 s DRSUAPI DsUnbind response
  Note over p0,p1: 29 more frame(s) not drawn, 29 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044", "0.046", "0.048"]
  y-axis "frames"
  bar [2, 2, 2, 2, 2, 2, 2, 2, 3, 1, 3, 1, 3, 1, 3, 1, 2, 3, 2, 1, 2, 3, 2, 1, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 31
  "DRSUAPI" : 12
  "DCERPC" : 5
  "EPM" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:50 bytes:5798
  ip                                     frames:50 bytes:5798
    tcp                                  frames:50 bytes:5798
      dcerpc                             frames:19 bytes:3938
        epm                              frames:2 bytes:284
        drsuapi                          frames:12 bytes:2760
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.10                 23 2854 bytes      27 2944 bytes      50 5798 bytes     0.000000000         0.0490
```

Packets (first 40 of 50) (`tshark -n -r attack.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.10 → 10.0.0.15    TCP 60 135 → 50110 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.10    DCERPC 126 Bind: call_id: 1, Fragment: Single, 1 context items: EPMv4 V3.0 (32bit NDR)
    5   0.004000    10.0.0.10 → 10.0.0.15    TCP 60 135 → 50110 [ACK] Seq=1 Ack=73 Win=65535 Len=0
    6   0.005000    10.0.0.10 → 10.0.0.15    DCERPC 114 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
    7   0.006000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [ACK] Seq=73 Ack=61 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.10    EPM 154 Map request[Long frame (44 bytes)]
    9   0.008000    10.0.0.10 → 10.0.0.15    TCP 60 135 → 50110 [ACK] Seq=61 Ack=173 Win=65535 Len=0
   10   0.009000    10.0.0.10 → 10.0.0.15    EPM 130 Map response[Long frame (12 bytes)]
   11   0.010000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [ACK] Seq=173 Ack=137 Win=65535 Len=0
   12   0.011000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [FIN, ACK] Seq=173 Ack=137 Win=65535 Len=0
   13   0.012000    10.0.0.10 → 10.0.0.15    TCP 60 135 → 50110 [FIN, ACK] Seq=137 Ack=174 Win=65535 Len=0
   14   0.013000    10.0.0.15 → 10.0.0.10    TCP 60 50110 → 135 [ACK] Seq=174 Ack=138 Win=65535 Len=0
   15   0.014000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [SYN] Seq=0 Win=65535 Len=0
   16   0.015000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
   17   0.016000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=1 Ack=1 Win=65535 Len=0
   18   0.017000    10.0.0.15 → 10.0.0.10    DCERPC 174 Bind: call_id: 1, Fragment: Single, 1 context items: DRSUAPI V4.0 (32bit NDR), NTLMSSP_NEGOTIATE
   19   0.018000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=1 Ack=121 Win=65535 Len=0
   20   0.019000    10.0.0.10 → 10.0.0.15    DCERPC 198 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance, NTLMSSP_CHALLENGE
   21   0.020000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=121 Ack=145 Win=65535 Len=0
   22   0.021000    10.0.0.15 → 10.0.0.10    DCERPC 282 AUTH3: call_id: 1, Fragment: Single, NTLMSSP_AUTH, User: LAB\alice
   23   0.022000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=145 Ack=349 Win=65535 Len=0
   24   0.023000    10.0.0.15 → 10.0.0.10    DRSUAPI 150 DsBind request
   25   0.024000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=145 Ack=445 Win=65535 Len=0
   26   0.025000    10.0.0.10 → 10.0.0.15    DRSUAPI 214 DsBind response
   27   0.026000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=445 Ack=305 Win=65535 Len=0
   28   0.027000    10.0.0.15 → 10.0.0.10    DRSUAPI 150 DsGetDomainControllerInfo request
   29   0.028000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=305 Ack=541 Win=65535 Len=0
   30   0.029000    10.0.0.10 → 10.0.0.15    DRSUAPI 214 DsGetDomainControllerInfo response
   31   0.030000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=541 Ack=465 Win=65535 Len=0
   32   0.031000    10.0.0.15 → 10.0.0.10    DRSUAPI 230 DsCrackNames request
   33   0.032000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=465 Ack=717 Win=65535 Len=0
   34   0.033000    10.0.0.10 → 10.0.0.15    DRSUAPI 294 DsCrackNames response
   35   0.034000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=717 Ack=705 Win=65535 Len=0
   36   0.035000    10.0.0.15 → 10.0.0.10    DRSUAPI 262 DsGetNCChanges request
   37   0.036000    10.0.0.10 → 10.0.0.15    TCP 60 49667 → 50111 [ACK] Seq=705 Ack=925 Win=65535 Len=0
   38   0.037000    10.0.0.10 → 10.0.0.15    DRSUAPI 326 DsGetNCChanges response
   39   0.038000    10.0.0.15 → 10.0.0.10    TCP 60 50111 → 49667 [ACK] Seq=925 Ack=977 Win=65535 Len=0
   40   0.039000    10.0.0.15 → 10.0.0.10    DRSUAPI 262 DsGetNCChanges request
… 10 more
```

</details>

## Mechanism: DCSync with MS-DRSR IDL_DRSGetNCChanges

**Who is who:** the attacker is 10.0.0.15, a domain-joined workstation running a DCSync client (mimikatz lsadump::dcsync); the victim is 10.0.0.10, the domain controller. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (DCSync client)
  participant DC as 10.0.0.10 (domain controller)
  A->>DC: TCP 135 bind EPM, ept_map(drsuapi)
  DC-->>A: port 49667
  A->>DC: TCP 49667 bind drsuapi v4.0 (NTLMSSP, privacy)
  A->>DC: IDL_DRSBind (opnum 0)
  A->>DC: IDL_DRSGetNCChanges (opnum 3) for krbtgt
  DC-->>A: replicated secrets (encrypted)
```

DCSync asks a domain controller to replicate an account object exactly as another DC would, with the directory replication RPC interface (MS-DRSR drsuapi). The request that returns the secrets is IDL_DRSGetNCChanges (opnum 3). Packet privacy hides the stub, but the bind (interface UUID) and each request header (opnum) stay in clear. A detector keys on a drsuapi bind followed by an opnum-3 request in the same connection; only domain controllers replicate, so the same request from a workstation is DCSync.

### In this trace

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant DC as 10.0.0.10
  A->>DC: EPM lookup, drsuapi bind, AUTH3, opnums 0, 16, 12, 3, 3, 1
```

Rule 1092360 fires. Synthetic (crafted).

### References

- [T1003.006](https://attack.mitre.org/techniques/T1003/006/) — DCSync
- [Stamus Networks lateral movement ruleset](https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz) — drsuapi UUID, IDL_DRSGetNCChanges opnum 3
- [Active Directory DCSync: Deconstructing MS-DRSR](https://blogs.redwan.work/2026/09/active-directory-dcsync-deconstructing.html) — dynamic TCP endpoint via EPM, packet privacy

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 135 && dcerpc.cn_bind_to_uuid == e1af8308-5d1f-11c9-91a4-08002b14a0fa", "min": 1, "claim": "endpoint-mapper bind on TCP 135"},
  {"filter": "dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2", "min": 1, "claim": "MS-DRSR drsuapi bind (e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0) on the dynamic port"},
  {"filter": "tcp.port == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 3", "min": 2, "claim": "IDL_DRSGetNCChanges requests (opnum 3)"},
  {"filter": "dcerpc.auth_level == 6", "min": 2, "claim": "packet privacy: the stub is opaque"},
  {"filter": "dcerpc", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 50 frames (1..10000)
- PASS 'tcp.port == 135 && dcerpc.cn_bind_to_uuid == e1af8308-5d1f-11c9-91a4-08002b14a0fa' matches 1 frame(s), expected 1..∞ [claim: endpoint-mapper bind on TCP 135]
- PASS 'dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2' matches 1 frame(s), expected 1..∞ [claim: MS-DRSR drsuapi bind (e3514235-4b06-11d1-ab04-00c04fc2dcd2 v4.0) on the dynamic port]
- PASS 'tcp.port == 49667 && dcerpc.pkt_type == 0 && dcerpc.opnum == 3' matches 2 frame(s), expected 2..∞ [claim: IDL_DRSGetNCChanges requests (opnum 3)]
- PASS 'dcerpc.auth_level == 6' matches 15 frame(s), expected 2..∞ [claim: packet privacy: the stub is opaque]
- PASS 'dcerpc' matches 19 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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
- **Command:** `cyberlab craft <lab> attack.pcap --script gen.py -- attack.pcap@t1003`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1003-dcsync`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack.pcap --script gen.py -- attack.pcap@t1003` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `ad8678f3f0ada73560d70c34b5327cddb8ca445b7c9a58647492b49fc095705f`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
