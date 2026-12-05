# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:34Z; regenerate with: cyberlab doc <lab> attack.pcap -->

2 connections: anonymous IPC$ session, NT_TRANSACT function 0 declaring a 0x11000-byte FEA list, 16 TRANSACTION2_SECONDARY fragments (mode attack).

| | |
|---|---|
| Mission | EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144), [CVE-2017-0143](https://nvd.nist.gov/vuln/detail/CVE-2017-0143) |
| Lab | `1091315.eternalblue_smb1` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:51:02Z |
| Frames | 112 (ether, pcap) |
| Duration | 0.088994 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 79744 bytes |
| SHA-256 | `17685016c473634992df3cc1dcd99b15c17be0025a130d553bc5a9516152e327` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.35`**; **Server `10.26.3.42`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.35"]
    n1["Server<br/>10.26.3.42"]
  end
  n0 -- "75 frames" --> n1
  n1 -- "37 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.35` | `02:00:00:00:00:01` | — | 75 | 37 | `Roles:` line in mechanism.md |
| Server | `10.26.3.42` | `02:00:00:00:00:02` | — | 37 | 75 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (attack.mitre.org/techniques/T1210/, fetched 2026-12-05) |
| Vulnerability (CVE) | [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | and |
| Vulnerability (CVE) | [CVE-2017-0143](https://nvd.nist.gov/vuln/detail/CVE-2017-0143) | (cve.org, fetched 2026-12-05) |
| Other | — | ET Open 2024217/2024430 (Trans2 secondary heap spray shapes) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** rapid7/metasploit-framework modules/exploits/windows/smb/ms17_010_eternalblue.rb: send_big_trans2 sends SMB_COM_NT_TRANSACT with setup/function 0, 30 zero parameter bytes, TotalDataCount = FEA list length (>= 0x10000) and a first fragment of data.length % 4096 bytes; send_trans2_second sends the rest as SMB_COM_TRANSACTION2_SECONDARY 4096-byte fragments; a second connection repeats the NT_TRANSACT. Only the headers are faithful: the data is an inert filler (no FEA overflow entries, no srvnet buffer, no shellcode)

## What it contains

- **Protocol:** SMB1 (NT LM 0.12) on TCP 445
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091315, 1091316
- **Mission scope:** crafted (synthetic) traces for Snort 3 rule(s) 1091315, 1091316 (issue #91 batch 2, group G3, T1210)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

30 of 112 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.35
  participant p1 as Server<br/>10.26.3.42
  p0->>p1: [1] 0.000 s TCP 50401 → 445 [SYN]
  p0->>p1: [4] 0.002 s SMB Negotiate Protocol Request
  p1->>p0: [6] 0.004 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.005 s SMB Session Setup AndX Request[Malformed Packet]
  p1->>p0: [10] 0.006 s SMB Session Setup AndX Response[Malformed Packet]
  p0->>p1: [12] 0.008 s SMB Tree Connect AndX Request, Path: \\10.26.3.42\IPC$
  p1->>p0: [14] 0.009 s SMB Tree Connect AndX Response
  p0->>p1: [16] 0.011 s SMB NT Trans Request, #lt;unknown#gt;
  p1->>p0: [18] 0.012 s SMB NT Trans Response, #lt;unknown (0)#gt;
  p0->>p1: [20] 0.014 s TCP Session message
  p0->>p1: [21] 0.015 s TCP 50401 → 445 [ACK]
  p0->>p1: [22] 0.016 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [24] 0.017 s TCP Session message
  p0->>p1: [25] 0.018 s TCP 50401 → 445 [ACK]
  p0->>p1: [26] 0.019 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [28] 0.021 s TCP Session message
  p0->>p1: [29] 0.022 s TCP 50401 → 445 [ACK]
  p0->>p1: [30] 0.023 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [32] 0.024 s TCP Session message
  p0->>p1: [33] 0.025 s TCP 50401 → 445 [ACK]
  p0->>p1: [34] 0.026 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [36] 0.028 s TCP Session message
  p0->>p1: [37] 0.029 s TCP 50401 → 445 [ACK]
  p0->>p1: [38] 0.030 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [40] 0.031 s TCP Session message
  p0->>p1: [41] 0.032 s TCP 50401 → 445 [ACK]
  p0->>p1: [42] 0.033 s SMB Trans2 Secondary Request, FID: 0xffff
  p0->>p1: [44] 0.035 s TCP Session message
  p0->>p1: [45] 0.036 s TCP 50401 → 445 [ACK]
  p0->>p1: [46] 0.037 s SMB Trans2 Secondary Request, FID: 0xffff
  Note over p0,p1: 82 more frame(s) not drawn, 43 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085"]
  y-axis "frames"
  bar [7, 8, 6, 6, 5, 6, 6, 5, 6, 6, 6, 5, 6, 7, 7, 6, 6, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 79
  "SMB" : 33
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:112 bytes:77928
  ip                                     frames:112 bytes:77928
    tcp                                  frames:112 bytes:77928
      nbss                               frames:33 bytes:24430
        smb                              frames:33 bytes:24430
          _ws.malformed                  frames:4 bytes:584
          tcp.segments                   frames:17 bytes:22338
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.35           <-> 10.26.3.42                37 2516 bytes      75 75 kB         112 77 kB         0.000000000         0.0890
```

Packets (first 40 of 112) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.35 → 10.26.3.42   SMB 105 Negotiate Protocol Request
    5   0.002500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=1 Ack=52 Win=64240 Len=0
    6   0.003500   10.26.3.42 → 10.26.3.35   SMB 143 Negotiate Protocol Response
    7   0.004000   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [ACK] Seq=52 Ack=90 Win=64240 Len=0
    8   0.005000   10.26.3.35 → 10.26.3.42   SMB 156 Session Setup AndX Request[Malformed Packet]
    9   0.005500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=90 Ack=154 Win=64240 Len=0
   10   0.006499   10.26.3.42 → 10.26.3.35   SMB 136 Session Setup AndX Response[Malformed Packet]
   11   0.006999   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [ACK] Seq=154 Ack=172 Win=64240 Len=0
   12   0.007999   10.26.3.35 → 10.26.3.42   SMB 144 Tree Connect AndX Request, Path: \\10.26.3.42\IPC$
   13   0.008499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=172 Ack=244 Win=64240 Len=0
   14   0.009499   10.26.3.42 → 10.26.3.35   SMB 103 Tree Connect AndX Response
   15   0.009999   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [ACK] Seq=244 Ack=221 Win=64240 Len=0
   16   0.010999   10.26.3.35 → 10.26.3.42   SMB 166 NT Trans Request, <unknown>
   17   0.011499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=221 Ack=356 Win=64240 Len=0
   18   0.012499   10.26.3.42 → 10.26.3.35   SMB 93 NT Trans Response, <unknown (0)>
   19   0.012999   10.26.3.35 → 10.26.3.42   TCP 54 50401 → 445 [ACK] Seq=356 Ack=260 Win=64240 Len=0
   20   0.013999   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
   21   0.014999   10.26.3.35 → 10.26.3.42   TCP 1502 50401 → 445 [ACK] Seq=1804 Ack=260 Win=64240 Len=1448 [TCP segment of a reassembled PDU]
   22   0.015999   10.26.3.35 → 10.26.3.42   SMB 1314 Trans2 Secondary Request, FID: 0xffff
   23   0.016499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=260 Ack=4512 Win=64240 Len=0
   24   0.017499   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
   25   0.018499   10.26.3.35 → 10.26.3.42   TCP 1502 50401 → 445 [ACK] Seq=5960 Ack=260 Win=64240 Len=1448 [TCP segment of a reassembled PDU]
   26   0.019499   10.26.3.35 → 10.26.3.42   SMB 1314 Trans2 Secondary Request, FID: 0xffff
   27   0.019999   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=260 Ack=8668 Win=64240 Len=0
   28   0.020998   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
   29   0.021998   10.26.3.35 → 10.26.3.42   TCP 1502 50401 → 445 [ACK] Seq=10116 Ack=260 Win=64240 Len=1448 [TCP segment of a reassembled PDU]
   30   0.022998   10.26.3.35 → 10.26.3.42   SMB 1314 Trans2 Secondary Request, FID: 0xffff
   31   0.023498   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=260 Ack=12824 Win=64240 Len=0
   32   0.024498   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
   33   0.025498   10.26.3.35 → 10.26.3.42   TCP 1502 50401 → 445 [ACK] Seq=14272 Ack=260 Win=64240 Len=1448 [TCP segment of a reassembled PDU]
   34   0.026498   10.26.3.35 → 10.26.3.42   SMB 1314 Trans2 Secondary Request, FID: 0xffff
   35   0.026998   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=260 Ack=16980 Win=64240 Len=0
   36   0.027998   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
   37   0.028998   10.26.3.35 → 10.26.3.42   TCP 1502 50401 → 445 [ACK] Seq=18428 Ack=260 Win=64240 Len=1448 [TCP segment of a reassembled PDU]
   38   0.029998   10.26.3.35 → 10.26.3.42   SMB 1314 Trans2 Secondary Request, FID: 0xffff
   39   0.030498   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50401 [ACK] Seq=260 Ack=21136 Win=64240 Len=0
   40   0.031498   10.26.3.35 → 10.26.3.42   TCP 1502 Session message [TCP segment of a reassembled PDU]
… 72 more
```

</details>

## Mechanism: EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1

**Who is who:** client = 10.26.3.35 (attacker running the exploit); server = 10.26.3.42 (SMB1 server). Crafted traces: addresses are fixed by the generator.

rapid7/metasploit-framework modules/exploits/windows/smb/ms17_010_eternalblue.rb: send_big_trans2 sends SMB_COM_NT_TRANSACT with setup/function 0, 30 zero parameter bytes, TotalDataCount = FEA list length (>= 0x10000) and a first fragment of data.length % 4096 bytes; send_trans2_second sends the rest as SMB_COM_TRANSACTION2_SECONDARY 4096-byte fragments; a second connection repeats the NT_TRANSACT. Only the headers are faithful: the data is an inert filler (no FEA overflow entries, no srvnet buffer, no shellcode).

### In this trace

Crafted (synthetic) by `python3 gen_eternalblue.py attack` with wire.py frame builders: 2 connections: anonymous IPC$ session, NT_TRANSACT function 0 declaring a 0x11000-byte FEA list, 16 TRANSACTION2_SECONDARY fragments.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb.cmd == 0xa0", "min": 2, "claim": "NT_TRANSACT requests and responses"},
  {"filter": "smb.cmd == 0x33", "min": 10, "claim": "TRANSACTION2_SECONDARY fragments"},
  {"filter": "smb.cmd == 0x75", "min": 2, "claim": "IPC$ tree connects"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 112 frames (1..5000)
- PASS 'smb.cmd == 0xa0' matches 4 frame(s), expected 2..∞ [claim: NT_TRANSACT requests and responses]
- PASS 'smb.cmd == 0x33' matches 17 frame(s), expected 10..∞ [claim: TRANSACTION2_SECONDARY fragments]
- PASS 'smb.cmd == 0x75' matches 4 frame(s), expected 2..∞ [claim: IPC$ tree connects]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack.pcap"]
  s1["gen_eternalblue.py in the tools container, no network"]
  s2[("out/attack.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> attack.pcap --script gen_eternalblue.py -- attack`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen_eternalblue.py`](../gen_eternalblue.py) | `aaec932813ba9d8a…` | same |
| [`wire.py`](../wire.py) | `4e5cb3f7612143fa…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091315.eternalblue_smb1`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack.pcap --script gen_eternalblue.py -- attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_eternalblue.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `17685016c473634992df3cc1dcd99b15c17be0025a130d553bc5a9516152e327`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
