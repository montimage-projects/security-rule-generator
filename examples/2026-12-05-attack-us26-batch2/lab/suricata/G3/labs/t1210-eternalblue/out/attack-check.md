# attack-check.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:49Z; regenerate with: cyberlab doc <lab> attack-check.pcap -->

Check: PeekNamedPipe FID 0 answered STATUS_INSUFF_SERVER_RESOURCES, DoublePulsar TRANS2 SESSION_SETUP; rules 1092341 and 1092342 fire.

| | |
|---|---|
| Mission | Metasploit MS17-010 EternalBlue wire markers on SMB1 (vulnerability check, DoublePulsar knock, NT_TRANSACT/TRANS2_SECONDARY exploit framing with zero data), and normal SMB1 transactions |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) |
| Lab | `t1210-eternalblue` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:48Z |
| Frames | 30 (ether, pcap) |
| Duration | 0.029000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 3395 bytes |
| SHA-256 | `591ec78185a2e116d3bd394ef4e89db306c8326f12ef35f1b49196013ee06665` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `10.0.0.66`** attacks **Victim `10.0.0.20`**. The trace is crafted: the generator wrote these addresses, and no host or network was involved.

```mermaid
flowchart LR
  subgraph net["crafted trace: addresses written by the generator, no network used"]
    n0["Attacker<br/>10.0.0.66"]
    n1["Victim<br/>10.0.0.20"]
  end
  n0 -- "16 frames" --> n1
  n1 -- "14 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `10.0.0.66` | `02:00:00:00:00:42` | — | 16 | 14 | `Roles:` line in mechanism.md |
| Victim | `10.0.0.20` | `02:00:01:00:00:14` | — | 14 | 16 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (attack.mitre.org) |
| Vulnerability (CVE) | [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | (cve.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** rapid7/metasploit-framework ms17_010_eternalblue.rb (send_big_trans2: NT_TRANSACT, setup 0, TotalDataCount = FEA list size, then TRANS2_SECONDARY) and smb_ms17_010.rb (make_smb_trans_ms17_010: TRANSACTION PeekNamedPipe FID 0 \PIPE\, make_smb_trans2_doublepulsar: TRANS2 SESSION_SETUP MID 65); ET Open MS17-010 rules → gen.py writes the headers with all data bytes zero (no FEA list, no shellcode)

## What it contains

- **Protocol:** SMB1 over TCP 445
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092340, 1092341, 1092342
- **Mission scope:** SMB1 transaction shapes of Metasploit ms17_010_eternalblue and smb_ms17_010, for Suricata rules 1092340, 1092341, 1092342
- **Requested:** 2026-12-05: suricata-G3 request → attack-check.pcap, attack-exploit.pcap, benign.pcap

### Exchange

13 of 30 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>10.0.0.66
  participant p1 as Victim<br/>10.0.0.20
  p0->>p1: [1] 0.000 s TCP 50150 → 445 [SYN]
  p0->>p1: [4] 0.003 s SMB Negotiate Protocol Request
  p1-->>p0: [6] 0.005 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.007 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.009 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE, Erro…
  p0->>p1: [12] 0.011 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: \
  p1-->>p0: [14] 0.013 s SMB Session Setup AndX Response
  p0->>p1: [16] 0.015 s SMB Tree Connect AndX Request, Path: \\10.0.0.20\IPC$
  p1-->>p0: [18] 0.017 s SMB Tree Connect AndX Response
  p0->>p1: [20] 0.019 s SMB Pipe PeekNamedPipe Request, FID: 0x0000
  p1-->>p0: [22] 0.021 s SMB Trans Response, Error: STATUS_INSUFF_SERVER_RESOURCES
  p0->>p1: [24] 0.023 s SMB Trans2 Request, SESSION_SETUP
  p1-->>p0: [26] 0.025 s SMB Trans2 Response, SESSION_SETUP, Error: STATUS_NOT_IM…
  Note over p0,p1: 17 more frame(s) not drawn, 17 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022", "0.023", "0.024", "0.025", "0.026", "0.027", "0.028", "0.029"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 2, 0, 2, 0, 2, 0, 1, 2, 1, 0, 1, 2, 1, 0, 1, 2, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 18
  "SMB" : 11
  "SMB Pipe" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:30 bytes:2891
  ip                                     frames:30 bytes:2891
    tcp                                  frames:30 bytes:2891
      nbss                               frames:12 bytes:1811
        smb                              frames:12 bytes:1811
          smb_pipe                       frames:1 bytes:132
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.66            <-> 10.0.0.20                 14 1270 bytes      16 1621 bytes      30 2891 bytes     0.000000000         0.0290
```

Packets (`tshark -n -r attack-check.pcap`):

```text
    1   0.000000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.66 → 10.0.0.20    SMB 116 Negotiate Protocol Request
    5   0.004000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=1 Ack=63 Win=65535 Len=0
    6   0.005000    10.0.0.20 → 10.0.0.66    SMB 177 Negotiate Protocol Response
    7   0.006000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=63 Ack=124 Win=65535 Len=0
    8   0.007000    10.0.0.66 → 10.0.0.20    SMB 195 Session Setup AndX Request, NTLMSSP_NEGOTIATE
    9   0.008000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=124 Ack=204 Win=65535 Len=0
   10   0.009000    10.0.0.20 → 10.0.0.66    SMB 204 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   11   0.010000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=204 Ack=274 Win=65535 Len=0
   12   0.011000    10.0.0.66 → 10.0.0.20    SMB 317 Session Setup AndX Request, NTLMSSP_AUTH, User: \
   13   0.012000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=274 Ack=467 Win=65535 Len=0
   14   0.013000    10.0.0.20 → 10.0.0.66    SMB 110 Session Setup AndX Response
   15   0.014000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=467 Ack=330 Win=65535 Len=0
   16   0.015000    10.0.0.66 → 10.0.0.20    SMB 125 Tree Connect AndX Request, Path: \\10.0.0.20\IPC$
   17   0.016000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=330 Ack=538 Win=65535 Len=0
   18   0.017000    10.0.0.20 → 10.0.0.66    SMB 113 Tree Connect AndX Response
   19   0.018000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=538 Ack=389 Win=65535 Len=0
   20   0.019000    10.0.0.66 → 10.0.0.20    SMB Pipe 132 PeekNamedPipe Request, FID: 0x0000
   21   0.020000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=389 Ack=616 Win=65535 Len=0
   22   0.021000    10.0.0.20 → 10.0.0.66    SMB 93 Trans Response, Error: STATUS_INSUFF_SERVER_RESOURCES
   23   0.022000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=616 Ack=428 Win=65535 Len=0
   24   0.023000    10.0.0.66 → 10.0.0.20    SMB 136 Trans2 Request, SESSION_SETUP
   25   0.024000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [ACK] Seq=428 Ack=698 Win=65535 Len=0
   26   0.025000    10.0.0.20 → 10.0.0.66    SMB 93 Trans2 Response, SESSION_SETUP, Error: STATUS_NOT_IMPLEMENTED
   27   0.026000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=698 Ack=467 Win=65535 Len=0
   28   0.027000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [FIN, ACK] Seq=698 Ack=467 Win=65535 Len=0
   29   0.028000    10.0.0.20 → 10.0.0.66    TCP 60 445 → 50150 [FIN, ACK] Seq=467 Ack=699 Win=65535 Len=0
   30   0.029000    10.0.0.66 → 10.0.0.20    TCP 60 50150 → 445 [ACK] Seq=699 Ack=468 Win=65535 Len=0
```

</details>

## Mechanism: EternalBlue (MS17-010, CVE-2017-0144) SMB1 transaction markers

**Who is who:** the attacker is 10.0.0.66 running Metasploit; the victim is 10.0.0.20, an SMB1 server. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.66 (Metasploit)
  participant V as 10.0.0.20 (SMB1 server)
  A->>V: TRANSACTION PeekNamedPipe FID 0 \PIPE\
  V-->>A: STATUS_INSUFF_SERVER_RESOURCES (unpatched)
  A->>V: NT_TRANSACT (function 0, TotalDataCount > 0x10000)
  A->>V: TRANS2_SECONDARY fragments (FEA list)
```

EternalBlue overflows the SMB1 server while it converts an OS/2 FEA list larger than 0x10000 bytes. Metasploit sends the list in an NT_TRANSACT request with an undefined function code 0 and finishes it with TRANS2_SECONDARY messages, a mix that normal clients never produce. Its vulnerability check sends a PeekNamedPipe transaction on FID 0 and its DoublePulsar check a TRANS2 SESSION_SETUP (subcommand 0x000e, reserved). The rules key on those header fields only.

### In this trace

```mermaid
sequenceDiagram
  participant A as 10.0.0.66
  participant V as 10.0.0.20
  A->>V: PeekNamedPipe FID 0, TRANS2 SESSION_SETUP MID 65
```

Rules 1092341 and 1092342 fire. Synthetic (crafted).

### References

- [ms17_010_eternalblue.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb) — send_big_trans2, send_trans2_second
- [smb_ms17_010.rb](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/smb/smb_ms17_010.rb) — PeekNamedPipe FID 0 check, DoublePulsar knock
- [CVE-2017-0144](https://www.cve.org/CVERecord?id=CVE-2017-0144)
- [T1210](https://attack.mitre.org/techniques/T1210/)
- [ET Open rules](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) — ETERNALBLUE probe and exploit signatures

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb.cmd == 0x25 && smb.nt_status == 0xc0000205", "min": 1, "claim": "smb_ms17_010.rb: TRANSACTION PeekNamedPipe FID 0 answered STATUS_INSUFF_SERVER_RESOURCES"},
  {"filter": "smb.cmd == 0x32 && smb.mid == 65", "min": 2, "claim": "DoublePulsar knock: TRANS2 SESSION_SETUP with MID 65"},
  {"filter": "smb", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 30 frames (1..10000)
- PASS 'smb.cmd == 0x25 && smb.nt_status == 0xc0000205' matches 1 frame(s), expected 1..∞ [claim: smb_ms17_010.rb: TRANSACTION PeekNamedPipe FID 0 answered STATUS_INSUFF_SERVER_RESOURCES]
- PASS 'smb.cmd == 0x32 && smb.mid == 65' matches 2 frame(s), expected 2..∞ [claim: DoublePulsar knock: TRANS2 SESSION_SETUP with MID 65]
- PASS 'smb' matches 12 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft attack-check.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/attack-check.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/attack-check.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- **Command:** `cyberlab craft <lab> attack-check.pcap --script gen.py -- attack-check.pcap@t1210`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-eternalblue`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> attack-check.pcap --script gen.py -- attack-check.pcap@t1210` with the copy as `<lab-dir>`. It regenerates `out/attack-check.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `591ec78185a2e116d3bd394ef4e89db306c8326f12ef35f1b49196013ee06665`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace: regenerate or keep that trace first. The expectations still decide whether the rerun shows what this trace shows.
