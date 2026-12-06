# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:34Z; regenerate with: cyberlab doc <lab> benign.pcap -->

SMB1 session with NTLMSSP, IPC$ and a disk share, TRANS2 QUERY_FS_INFO, FIND_FIRST2, QUERY_PATH_INFO, NT_TRANSACT NOTIFY_CHANGE, NT_CREATE_ANDX, CLOSE (mode benign).

| | |
|---|---|
| Mission | EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144), [CVE-2017-0143](https://nvd.nist.gov/vuln/detail/CVE-2017-0143) |
| Lab | `1091315.eternalblue_smb1` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:51:04Z |
| Frames | 50 (ether, pcap) |
| Duration | 0.035497 seconds (first packet 2025-12-05 16:00:00.000500 UTC) |
| Size | 5165 bytes |
| SHA-256 | `231a5bc6524f80cc4103adf2d2798a5104990e88c36d52ddf4c5ea7e7167567d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.26.3.35`** talks to **Server `10.26.3.42`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Client<br/>10.26.3.35"]
    n1["Server<br/>10.26.3.42"]
  end
  n0 -- "26 frames" --> n1
  n1 -- "24 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.26.3.35` | `02:00:00:00:00:01` | — | 26 | 24 | `Roles:` line in mechanism.md |
| Server | `10.26.3.42` | `02:00:00:00:00:02` | — | 24 | 26 | `Roles:` line in mechanism.md |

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

23 of 50 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.26.3.35
  participant p1 as Server<br/>10.26.3.42
  p0->>p1: [1] 0.000 s TCP 50411 → 445 [SYN]
  p0->>p1: [4] 0.002 s SMB Negotiate Protocol Request
  p1-->>p0: [6] 0.004 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.005 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE[Malform…
  p1-->>p0: [10] 0.006 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE[Malfo…
  p0->>p1: [12] 0.008 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: \[Ma…
  p1-->>p0: [14] 0.009 s SMB Session Setup AndX Response
  p0->>p1: [16] 0.011 s SMB Tree Connect AndX Request, Path: \\10.26.3.42\IPC$
  p1-->>p0: [18] 0.012 s SMB Tree Connect AndX Response
  p0->>p1: [20] 0.014 s SMB Trans2 Request, QUERY_FS_INFO, Unknown (0x00)
  p1-->>p0: [22] 0.015 s SMB Trans2 Response, QUERY_FS_INFO
  p0->>p1: [24] 0.017 s SMB Tree Connect AndX Request, Path: \\10.26.3.42\shared
  p1-->>p0: [26] 0.018 s SMB Tree Connect AndX Response
  p0->>p1: [28] 0.020 s SMB Trans2 Request, FIND_FIRST2, Pattern: *
  p1-->>p0: [30] 0.021 s SMB Trans2 Response, FIND_FIRST2
  p0->>p1: [32] 0.023 s SMB Trans2 Request, QUERY_PATH_INFO
  p1-->>p0: [34] 0.024 s SMB Trans2 Response, QUERY_PATH_INFO
  p0->>p1: [36] 0.026 s SMB NT Trans Request, NT NOTIFY[Malformed Packet]
  p1-->>p0: [38] 0.027 s SMB NT Trans Response, NT NOTIFY
  p0->>p1: [40] 0.029 s SMB NT Create AndX Request, Path: \reports\q3.txt
  p1-->>p0: [42] 0.030 s SMB NT Create AndX Response, FID: 0x4000[Malformed Packe…
  p0->>p1: [44] 0.032 s SMB Close Request, FID: 0x4000
  p1-->>p0: [46] 0.033 s SMB Close Response, FID: 0x4000
  Note over p0,p1: 27 more frame(s) not drawn, 27 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034"]
  y-axis "frames"
  bar [3, 3, 3, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 2, 3, 3, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 28
  "SMB" : 22
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:50 bytes:4341
  ip                                     frames:50 bytes:4341
    tcp                                  frames:50 bytes:4341
      nbss                               frames:22 bytes:2829
        smb                              frames:22 bytes:2829
          _ws.malformed                  frames:4 bytes:646
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.26.3.35           <-> 10.26.3.42                24 1958 bytes      26 2383 bytes      50 4341 bytes     0.000000000         0.0355
```

Packets (first 40 of 50) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [SYN] Seq=0 Win=64240 Len=0
    2   0.000500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0
    3   0.001000   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=1 Ack=1 Win=64240 Len=0
    4   0.002000   10.26.3.35 → 10.26.3.42   SMB 105 Negotiate Protocol Request
    5   0.002500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=1 Ack=52 Win=64240 Len=0
    6   0.003500   10.26.3.42 → 10.26.3.35   SMB 143 Negotiate Protocol Response
    7   0.004000   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=52 Ack=90 Win=64240 Len=0
    8   0.005000   10.26.3.35 → 10.26.3.42   SMB 160 Session Setup AndX Request, NTLMSSP_NEGOTIATE[Malformed Packet]
    9   0.005500   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=90 Ack=158 Win=64240 Len=0
   10   0.006499   10.26.3.42 → 10.26.3.35   SMB 165 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   11   0.006999   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=158 Ack=201 Win=64240 Len=0
   12   0.007999   10.26.3.35 → 10.26.3.42   SMB 192 Session Setup AndX Request, NTLMSSP_AUTH, User: \[Malformed Packet]
   13   0.008499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=201 Ack=296 Win=64240 Len=0
   14   0.009499   10.26.3.42 → 10.26.3.35   SMB 117 Session Setup AndX Response
   15   0.009999   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=296 Ack=264 Win=64240 Len=0
   16   0.010999   10.26.3.35 → 10.26.3.42   SMB 144 Tree Connect AndX Request, Path: \\10.26.3.42\IPC$
   17   0.011499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=264 Ack=386 Win=64240 Len=0
   18   0.012499   10.26.3.42 → 10.26.3.35   SMB 103 Tree Connect AndX Response
   19   0.012999   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=386 Ack=313 Win=64240 Len=0
   20   0.013999   10.26.3.35 → 10.26.3.42   SMB 128 Trans2 Request, QUERY_FS_INFO, Unknown (0x00)
   21   0.014499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=313 Ack=460 Win=64240 Len=0
   22   0.015499   10.26.3.42 → 10.26.3.35   SMB 93 Trans2 Response, QUERY_FS_INFO
   23   0.015999   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=460 Ack=352 Win=64240 Len=0
   24   0.016999   10.26.3.35 → 10.26.3.42   SMB 145 Tree Connect AndX Request, Path: \\10.26.3.42\shared
   25   0.017499   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=352 Ack=551 Win=64240 Len=0
   26   0.018499   10.26.3.42 → 10.26.3.35   SMB 103 Tree Connect AndX Response
   27   0.018999   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=551 Ack=401 Win=64240 Len=0
   28   0.019999   10.26.3.35 → 10.26.3.42   SMB 144 Trans2 Request, FIND_FIRST2, Pattern: *
   29   0.020498   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=401 Ack=641 Win=64240 Len=0
   30   0.021498   10.26.3.42 → 10.26.3.35   SMB 93 Trans2 Response, FIND_FIRST2
   31   0.021998   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=641 Ack=440 Win=64240 Len=0
   32   0.022998   10.26.3.35 → 10.26.3.42   SMB 148 Trans2 Request, QUERY_PATH_INFO
   33   0.023498   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=440 Ack=735 Win=64240 Len=0
   34   0.024498   10.26.3.42 → 10.26.3.35   SMB 93 Trans2 Response, QUERY_PATH_INFO
   35   0.024998   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=735 Ack=479 Win=64240 Len=0
   36   0.025998   10.26.3.35 → 10.26.3.42   SMB 134 NT Trans Request, NT NOTIFY[Malformed Packet]
   37   0.026498   10.26.3.42 → 10.26.3.35   TCP 54 445 → 50411 [ACK] Seq=479 Ack=815 Win=64240 Len=0
   38   0.027498   10.26.3.42 → 10.26.3.35   SMB 93 NT Trans Response, NT NOTIFY
   39   0.027998   10.26.3.35 → 10.26.3.42   TCP 54 50411 → 445 [ACK] Seq=815 Ack=518 Win=64240 Len=0
   40   0.028998   10.26.3.35 → 10.26.3.42   SMB 174 NT Create AndX Request, Path: \reports\q3.txt
… 10 more
```

</details>

## Mechanism: EternalBlue (MS17-010) SMB1 transaction shape of the Metasploit module (crafted, inert) and benign SMB1

**Who is who:** client = 10.26.3.35 (attacker running the exploit); server = 10.26.3.42 (SMB1 server). Crafted traces: addresses are fixed by the generator.

rapid7/metasploit-framework modules/exploits/windows/smb/ms17_010_eternalblue.rb: send_big_trans2 sends SMB_COM_NT_TRANSACT with setup/function 0, 30 zero parameter bytes, TotalDataCount = FEA list length (>= 0x10000) and a first fragment of data.length % 4096 bytes; send_trans2_second sends the rest as SMB_COM_TRANSACTION2_SECONDARY 4096-byte fragments; a second connection repeats the NT_TRANSACT. Only the headers are faithful: the data is an inert filler (no FEA overflow entries, no srvnet buffer, no shellcode).

### In this trace

Crafted (synthetic) by `python3 gen_eternalblue.py benign` with wire.py frame builders: SMB1 session with NTLMSSP, IPC$ and a disk share, TRANS2 QUERY_FS_INFO, FIND_FIRST2, QUERY_PATH_INFO, NT_TRANSACT NOTIFY_CHANGE, NT_CREATE_ANDX, CLOSE.

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb.cmd == 0x32", "min": 3, "claim": "TRANS2 requests"},
  {"filter": "smb.cmd == 0x33", "max": 0, "claim": "no secondary fragments"},
  {"filter": "smb.cmd == 0xa0", "min": 1, "claim": "a small NT_TRANSACT"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 50 frames (1..5000)
- PASS 'smb.cmd == 0x32' matches 6 frame(s), expected 3..∞ [claim: TRANS2 requests]
- PASS 'smb.cmd == 0x33' matches 0 frame(s), expected 0..0 [claim: no secondary fragments]
- PASS 'smb.cmd == 0xa0' matches 2 frame(s), expected 1..∞ [claim: a small NT_TRANSACT]

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign.pcap"]
  s1["gen_eternalblue.py in the tools container, no network"]
  s2[("out/benign.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- **Command:** `cyberlab craft <lab> benign.pcap --script gen_eternalblue.py -- benign`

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
3. Run `cyberlab craft <lab-dir> benign.pcap --script gen_eternalblue.py -- benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen_eternalblue.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `231a5bc6524f80cc4103adf2d2798a5104990e88c36d52ddf4c5ea7e7167567d`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
