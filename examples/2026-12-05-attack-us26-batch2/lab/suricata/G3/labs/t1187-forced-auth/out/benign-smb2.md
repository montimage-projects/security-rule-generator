# benign-smb2.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:44Z; regenerate with: cyberlab doc <lab> benign-smb2.pcap -->

The same SMB2 logon to the internal server 10.0.0.20; stays silent.

| | |
|---|---|
| Mission | forced SMB authentication of an internal client to an outside server (NTLMSSP_AUTH over SMB1 and SMB2), and the same logon to an internal file server |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `t1187-forced-auth` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:43Z |
| Frames | 26 (ether, pcap) |
| Duration | 0.025000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 3290 bytes |
| SHA-256 | `647d33dad9d495ad8eff9760472cb23c6b6797c0b468e72d252d7eb7959b98e6` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.0.0.15`** talks to **Server `10.0.0.20`**. The trace is derived from `attack-smb1.pcap` (a crafted trace) and `attack-smb2.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are those traces' unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack-smb1.pcap, attack-smb2.pcap by gen.py: addresses from there"]
    n0["Client<br/>10.0.0.15"]
    n1["Server<br/>10.0.0.20"]
  end
  n0 -- "14 frames" --> n1
  n1 -- "12 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.0.0.15` | `02:00:00:00:00:0f` | — | 14 | 12 | `Roles:` line in mechanism.md |
| Server | `10.0.0.20` | `02:00:01:00:00:14` | — | 12 | 14 | `Roles:` line in mechanism.md |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1187](https://attack.mitre.org/techniques/T1187/) | Forced Authentication (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1187 (a victim is made to authenticate over SMB to an attacker-controlled server, whose capture is then cracked with NTLMssp-Extract, which reads NTLMSSP type 2/3 messages from a pcap) → gen.py writes an SMB negotiate, NTLMSSP negotiate/challenge/authenticate session setup and tree connect; 198.51.100.66 (TEST-NET-2) stands for the outside attacker server

## What it contains

- **Protocol:** SMB1 and SMB2 over TCP 445
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092380
- **Mission scope:** NTLM authentication over SMB leaving the internal network, for Suricata rule 1092380
- **Requested:** 2026-12-05: suricata-G3 request → attack-smb2.pcap, attack-smb1.pcap, benign-smb2.pcap, benign-smb1.pcap

### Exchange

11 of 26 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.0.0.15
  participant p1 as Server<br/>10.0.0.20
  p0->>p1: [1] 0.000 s TCP 50141 → 445 [SYN]
  p0->>p1: [4] 0.003 s SMB2 Negotiate Protocol Request
  p1-->>p0: [6] 0.005 s SMB2 Negotiate Protocol Response
  p0->>p1: [8] 0.007 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.009 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [12] 0.011 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [14] 0.013 s SMB2 Session Setup Response
  p0->>p1: [16] 0.015 s SMB2 Tree Connect Request Tree: \\10.0.0.20\share
  p1-->>p0: [18] 0.017 s SMB2 Tree Connect Response
  p0->>p1: [20] 0.019 s SMB2 Session Logoff Request
  p1-->>p0: [22] 0.021 s SMB2 Session Logoff Response
  Note over p0,p1: 15 more frame(s) not drawn, 15 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021", "0.022", "0.023", "0.024", "0.025"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 2, 0, 2, 0, 2, 0, 1, 2, 1, 0, 1, 2, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 16
  "SMB2" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:26 bytes:2850
  ip                                     frames:26 bytes:2850
    tcp                                  frames:26 bytes:2850
      nbss                               frames:10 bytes:1890
        smb2                             frames:10 bytes:1890
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.20                 12 1276 bytes      14 1574 bytes      26 2850 bytes     0.000000000         0.0250
```

Packets (`tshark -n -r benign-smb2.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.20    SMB2 166 Negotiate Protocol Request
    5   0.004000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [ACK] Seq=1 Ack=113 Win=65535 Len=0
    6   0.005000    10.0.0.20 → 10.0.0.15    SMB2 220 Negotiate Protocol Response
    7   0.006000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=113 Ack=167 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.20    SMB2 220 Session Setup Request, NTLMSSP_NEGOTIATE
    9   0.008000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [ACK] Seq=167 Ack=279 Win=65535 Len=0
   10   0.009000    10.0.0.20 → 10.0.0.15    SMB2 233 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   11   0.010000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=279 Ack=346 Win=65535 Len=0
   12   0.011000    10.0.0.15 → 10.0.0.20    SMB2 358 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   13   0.012000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [ACK] Seq=346 Ack=583 Win=65535 Len=0
   14   0.013000    10.0.0.20 → 10.0.0.15    SMB2 139 Session Setup Response
   15   0.014000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=583 Ack=431 Win=65535 Len=0
   16   0.015000    10.0.0.15 → 10.0.0.20    SMB2 164 Tree Connect Request Tree: \\10.0.0.20\share
   17   0.016000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [ACK] Seq=431 Ack=693 Win=65535 Len=0
   18   0.017000    10.0.0.20 → 10.0.0.15    SMB2 138 Tree Connect Response
   19   0.018000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=693 Ack=515 Win=65535 Len=0
   20   0.019000    10.0.0.15 → 10.0.0.20    SMB2 126 Session Logoff Request
   21   0.020000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [ACK] Seq=515 Ack=765 Win=65535 Len=0
   22   0.021000    10.0.0.20 → 10.0.0.15    SMB2 126 Session Logoff Response
   23   0.022000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=765 Ack=587 Win=65535 Len=0
   24   0.023000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [FIN, ACK] Seq=765 Ack=587 Win=65535 Len=0
   25   0.024000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50141 [FIN, ACK] Seq=587 Ack=766 Win=65535 Len=0
   26   0.025000    10.0.0.15 → 10.0.0.20    TCP 60 50141 → 445 [ACK] Seq=766 Ack=588 Win=65535 Len=0
```

</details>

## Mechanism: Forced SMB authentication to an outside server

**Who is who:** the victim client is 10.0.0.15 (internal); the attacker server is 198.51.100.66 (stands for an outside host); the benign server is 10.0.0.20. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant C as 10.0.0.15 (victim client)
  participant S as 198.51.100.66 (attacker SMB server)
  C->>S: NEGOTIATE
  C->>S: SESSION_SETUP NTLMSSP_NEGOTIATE
  S-->>C: NTLMSSP_CHALLENGE
  C->>S: SESSION_SETUP NTLMSSP_AUTH (user, domain, NTLMv2 response)
```

The attacker makes a victim open a UNC path on a server it controls. Windows then logs on with NTLM and sends its NTLMv2 response, which the attacker extracts from the capture and cracks. Internal clients log on to internal file servers all the time; an NTLMSSP_AUTH sent over SMB to an address outside the organisation is the network trace of this forced logon (rule 1092380, HOME_NET to !HOME_NET).

### In this trace

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant S as 10.0.0.20
  C->>S: SMB2 NTLM logon to an internal file server
```

Rule 1092380 stays silent. Synthetic (crafted).

### References

- [T1187](https://attack.mitre.org/techniques/T1187/) — Forced Authentication
- [NTLMssp-Extract](https://github.com/sinnaj-r/NTLMssp-Extract) — extracts NetNTLMv2 from captured NTLMSSP type 2/3
- [ET INFO Outbound SMB NTLM Auth Attempt to External Address (2044665)](https://rules.evebox.org/pub/et/open/2044665) — same detection idea

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb2 && ntlmssp.messagetype == 0x00000003 && ip.dst == 10.0.0.20", "min": 1, "claim": "SMB2 NTLM logon to an internal file server"},
  {"filter": "ip.dst == 198.51.100.66", "max": 0},
  {"filter": "smb2", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 26 frames (1..10000)
- PASS 'smb2 && ntlmssp.messagetype == 0x00000003 && ip.dst == 10.0.0.20' matches 1 frame(s), expected 1..∞ [claim: SMB2 NTLM logon to an internal file server]
- PASS 'ip.dst == 198.51.100.66' matches 0 frame(s), expected 0..0
- PASS 'smb2' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign-smb2.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/benign-smb2.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign-smb2.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- **Command:** `cyberlab craft <lab> benign-smb2.pcap --script gen.py -- benign-smb2.pcap@t1187`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack-smb1.pcap` `f0e530e59b4005a03645915dfc2a443d6469916df46f22fa9807e4fdabe258af`
- `attack-smb2.pcap` `b8e42fd233af06ba4012527a52a658a77ba511b27b14de63dca2fa102f515a3b`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1187-forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign-smb2.pcap --script gen.py -- benign-smb2.pcap@t1187` with the copy as `<lab-dir>`. It regenerates `out/benign-smb2.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `647d33dad9d495ad8eff9760472cb23c6b6797c0b468e72d252d7eb7959b98e6`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
