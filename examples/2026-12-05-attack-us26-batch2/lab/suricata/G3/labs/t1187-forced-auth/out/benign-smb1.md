# benign-smb1.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:46Z; regenerate with: cyberlab doc <lab> benign-smb1.pcap -->

The same SMB1 logon to 10.0.0.20; stays silent.

| | |
|---|---|
| Mission | forced SMB authentication of an internal client to an outside server (NTLMSSP_AUTH over SMB1 and SMB2), and the same logon to an internal file server |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `t1187-forced-auth` |
| Origin | **crafted (synthetic)** |
| Created | 2026-12-05T20:58:45Z |
| Frames | 22 (ether, pcap) |
| Duration | 0.021000 seconds (first packet 2024-12-05 12:00:00.000000 UTC) |
| Size | 2590 bytes |
| SHA-256 | `cd4769c5cfb93959a3f5d9ff9237cdae44aff271490d619f331f10122fae9b3f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.0.0.15`** talks to **Server `10.0.0.20`**. The trace is derived from `attack-smb1.pcap` (a crafted trace), `attack-smb2.pcap` (a crafted trace) and `benign-smb2.pcap` (a crafted trace): `gen.py` edited or added frames, so its addresses are those traces' unless the script wrote them.

```mermaid
flowchart LR
  subgraph net["derived from attack-smb1.pcap, attack-smb2.pcap, benign-smb2.pcap by gen.py: addresses from there"]
    n0["Client<br/>10.0.0.15"]
    n1["Server<br/>10.0.0.20"]
  end
  n0 -- "12 frames" --> n1
  n1 -- "10 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.0.0.15` | `02:00:00:00:00:0f` | — | 12 | 10 | `Roles:` line in mechanism.md |
| Server | `10.0.0.20` | `02:00:01:00:00:14` | — | 10 | 12 | `Roles:` line in mechanism.md |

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

9 of 22 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.0.0.15
  participant p1 as Server<br/>10.0.0.20
  p0->>p1: [1] 0.000 s TCP 50140 → 445 [SYN]
  p0->>p1: [4] 0.003 s SMB Negotiate Protocol Request
  p1-->>p0: [6] 0.005 s SMB Negotiate Protocol Response
  p0->>p1: [8] 0.007 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [10] 0.009 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE, Erro…
  p0->>p1: [12] 0.011 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\…
  p1-->>p0: [14] 0.013 s SMB Session Setup AndX Response
  p0->>p1: [16] 0.015 s SMB Tree Connect AndX Request, Path: \\10.0.0.20\SHARE
  p1-->>p0: [18] 0.017 s SMB Tree Connect AndX Response
  Note over p0,p1: 13 more frame(s) not drawn, 13 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021"]
  y-axis "frames"
  bar [1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 2, 0, 2, 0, 2, 0, 1, 2, 1, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 14
  "SMB" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:22 bytes:2214
  ip                                     frames:22 bytes:2214
    tcp                                  frames:22 bytes:2214
      nbss                               frames:8 bytes:1374
        smb                              frames:8 bytes:1374
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.0.0.15            <-> 10.0.0.20                 10 964 bytes      12 1250 bytes      22 2214 bytes     0.000000000         0.0210
```

Packets (`tshark -n -r benign-smb1.pcap`):

```text
    1   0.000000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [SYN] Seq=0 Win=65535 Len=0
    2   0.001000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [SYN, ACK] Seq=0 Ack=1 Win=65535 Len=0
    3   0.002000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=1 Ack=1 Win=65535 Len=0
    4   0.003000    10.0.0.15 → 10.0.0.20    SMB 116 Negotiate Protocol Request
    5   0.004000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [ACK] Seq=1 Ack=63 Win=65535 Len=0
    6   0.005000    10.0.0.20 → 10.0.0.15    SMB 177 Negotiate Protocol Response
    7   0.006000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=63 Ack=124 Win=65535 Len=0
    8   0.007000    10.0.0.15 → 10.0.0.20    SMB 195 Session Setup AndX Request, NTLMSSP_NEGOTIATE
    9   0.008000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [ACK] Seq=124 Ack=204 Win=65535 Len=0
   10   0.009000    10.0.0.20 → 10.0.0.15    SMB 204 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   11   0.010000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=204 Ack=274 Win=65535 Len=0
   12   0.011000    10.0.0.15 → 10.0.0.20    SMB 333 Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\alice
   13   0.012000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [ACK] Seq=274 Ack=483 Win=65535 Len=0
   14   0.013000    10.0.0.20 → 10.0.0.15    SMB 110 Session Setup AndX Response
   15   0.014000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=483 Ack=330 Win=65535 Len=0
   16   0.015000    10.0.0.15 → 10.0.0.20    SMB 126 Tree Connect AndX Request, Path: \\10.0.0.20\SHARE
   17   0.016000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [ACK] Seq=330 Ack=555 Win=65535 Len=0
   18   0.017000    10.0.0.20 → 10.0.0.15    SMB 113 Tree Connect AndX Response
   19   0.018000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=555 Ack=389 Win=65535 Len=0
   20   0.019000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [FIN, ACK] Seq=555 Ack=389 Win=65535 Len=0
   21   0.020000    10.0.0.20 → 10.0.0.15    TCP 60 445 → 50140 [FIN, ACK] Seq=389 Ack=556 Win=65535 Len=0
   22   0.021000    10.0.0.15 → 10.0.0.20    TCP 60 50140 → 445 [ACK] Seq=556 Ack=390 Win=65535 Len=0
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
  C->>S: SMB1 NTLM logon to an internal file server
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
  {"filter": "smb && ntlmssp.messagetype == 0x00000003 && ip.dst == 10.0.0.20", "min": 1, "claim": "SMB1 NTLM logon to an internal file server"},
  {"filter": "ip.dst == 198.51.100.66", "max": 0},
  {"filter": "smb", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 22 frames (1..10000)
- PASS 'smb && ntlmssp.messagetype == 0x00000003 && ip.dst == 10.0.0.20' matches 1 frame(s), expected 1..∞ [claim: SMB1 NTLM logon to an internal file server]
- PASS 'ip.dst == 198.51.100.66' matches 0 frame(s), expected 0..0
- PASS 'smb' matches 8 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab craft benign-smb1.pcap"]
  s1["gen.py in the tools container, no network"]
  s2[("out/benign-smb1.pcap")]
  s3["verify against expect.json: 5 checks, PASS"]
  s4["out/benign-smb1.md"]
  s0 --> s1 --> s2 --> s3 --> s4
```

- **Generator:** crafted — no runnable Windows server or tool in the lab (Windows-only protocol endpoints and offensive tools); the rules key on header fields and fixed byte markers of single messages, which a crafted trace carries deterministically. Timing and segmentation are not claimed.
- **Command:** `cyberlab craft <lab> benign-smb1.pcap --script gen.py -- benign-smb1.pcap@t1187`

The trace was written by a script in the tools image with no network (`--network none`): every byte comes from the inputs below, nothing was captured.

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Traces in `out/` that the script names, as they were when it ran (it derives this trace from them):

- `attack-smb1.pcap` `f0e530e59b4005a03645915dfc2a443d6469916df46f22fa9807e4fdabe258af`
- `attack-smb2.pcap` `b8e42fd233af06ba4012527a52a658a77ba511b27b14de63dca2fa102f515a3b`
- `benign-smb2.pcap` `647d33dad9d495ad8eff9760472cb23c6b6797c0b468e72d252d7eb7959b98e6`

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`gen.py`](../gen.py) | `663a41afc17e9b14…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1187-forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab craft <lab-dir> benign-smb1.pcap --script gen.py -- benign-smb1.pcap@t1187` with the copy as `<lab-dir>`. It regenerates `out/benign-smb1.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**Same file only if `gen.py` is deterministic.** Rerun it from the same inputs and compare the sha256 with `cd4769c5cfb93959a3f5d9ff9237cdae44aff271490d619f331f10122fae9b3f`. A script that reads the clock or random numbers gives a different file each time; one that derives this trace from another trace in `out/` gives the same file only from that same source trace (see the list above). The expectations still decide whether the rerun shows what this trace shows.
