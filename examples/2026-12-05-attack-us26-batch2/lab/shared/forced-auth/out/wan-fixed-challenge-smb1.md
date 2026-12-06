# wan-fixed-challenge-smb1.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:56:03Z; regenerate with: cyberlab doc <lab> wan-fixed-challenge-smb1.pcap -->

As fixed-challenge-smb1 (SMB1/NT1), private -> outside. [Snort 1091335 / Suricata 1092381].

| | |
|---|---|
| Mission | Produce real SMB/NTLM forced-authentication traffic (T1187) from smbclient coerced to a rogue capture server, so the batch-2 forced-auth rules can be re-tested on real packets instead of crafted traces. |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `forced-auth` |
| Origin | **lab capture** |
| Created | 2026-12-06T00:27:30Z |
| Frames | 36 (ether, pcap) |
| Duration | 2.076982 seconds (first packet 2026-12-06 00:27:13.199127 UTC) |
| Size | 4976 bytes |
| SHA-256 | `bcf7d01537425b831209d691e3ac10c064cb4745d4c6a40ed33b4eded19b64b3` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.20.0.32`** talks to **Server `192.0.2.10`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>10.20.0.32"]
    n1["Server<br/>192.0.2.10<br/>service victim<br/>built from server-image/"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "17 frames" --> n1
  n1 -- "14 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -- "1 frame" --> n2
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.20.0.32` | `ca:0c:c3:d8:c7:60` | — | 21 | 14 | `Roles:` line in mechanism.md |
| Server | `192.0.2.10` | `22:a7:e8:20:8f:4c` | `victim` (built from `server-image/`) | 15 | 17 | `Roles:` line in mechanism.md |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 5 | the address itself |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1187](https://attack.mitre.org/techniques/T1187/) | Forced Authentication. CVE none |
| Other | — | CWE/CAPEC not checked (derived from the rules' ATT&CK id). |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** a rogue SMB server (impacket 0.12.0 smbserver, Responder/ntlmrelayx-style) answers the coerced client's NTLM negotiate with an NTLMSSP CHALLENGE carrying a FIXED server challenge 1122334455667788 (the legacy Responder.conf default, set explicitly here; stock impacket 0.12.0 smbserver.py sends 0xAA x8, see wan-stock-challenge) or a RANDOM one; smbclient (the coerced victim) completes the NTLM exchange. Benign is a normal session to a real Samba file server.

## What it contains

- **Protocol:** SMB2 and SMB1 over TCP 445 with NTLMSSP; cleartext (no SMB encryption; SMB signing default).
- **Made for:** calling agent (issue #91 Linux-only evidence refresh).
- **Mission scope:** SMB NTLM forced authentication against a rogue capture server with a fixed vs random server challenge (SMB2 and SMB1), for security-rule-generator #91 batch-2 rules (MMT 362, Snort 1091335, Suricata 1092380 SMB2 / 1092381 SMB1).
- **Tool version:** impacket = 0.12.0; Samba smbclient/smbd = 4.19.5 (Debian 12 / its samba package).
- **Era:** 2024-05..2026-05
- **Requested:** 2026-12-06: added wan-stock-challenge, wan-fixed-challenge, wan-fixed-challenge-smb1, wan-random-challenge, wan-benign (private -> outside addressing via run-time RFC 1918 aliases; stock impacket smbserver.py default challenge).

### Exchange

23 of 36 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.20.0.32
  participant p1 as Server<br/>192.0.2.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [2] 0.039 s ARP Who has 192.0.2.10? Tell 192.0.2.32
  p1-->>p0: [3] 0.039 s ARP 192.0.2.10 is at 22:a7:e8:20:8f:4c
  p0->>p1: [4] 0.039 s TCP 45838 → 445 [SYN]
  p1-->>p2: [5] 0.039 s ARP Who has 10.20.0.32? Tell 192.0.2.10
  p0->>p1: [6] 0.039 s ARP 10.20.0.32 is at ca:0c:c3:d8:c7:60
  p0->>p2: [13] 1.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [14] 2.001 s ARP ARP Announcement for 192.0.2.32
  p0->>p1: [15] 2.064 s TCP 45852 → 445 [SYN]
  p0->>p1: [18] 2.064 s SMB Negotiate Protocol Request
  p1-->>p0: [20] 2.066 s SMB Negotiate Protocol Response
  p0->>p1: [22] 2.067 s SMB Session Setup AndX Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [23] 2.070 s SMB Session Setup AndX Response, NTLMSSP_CHALLENGE, Erro…
  p0->>p1: [24] 2.070 s SMB Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\…
  p1-->>p0: [25] 2.072 s SMB Session Setup AndX Response
  p0->>p1: [26] 2.072 s SMB Tree Connect AndX Request, Path: \\192.0.2.10\PUBLIC
  p1-->>p0: [27] 2.073 s SMB Tree Connect AndX Response
  p0->>p1: [28] 2.073 s SMB Trans2 Request, FIND_FIRST2, Pattern: \*
  p1-->>p0: [29] 2.075 s SMB Trans2 Response, FIND_FIRST2, Files: . .. readme.txt
  p0->>p1: [30] 2.075 s SMB Trans2 Request, QUERY_FS_INFO, Query Full FS Size In…
  p1-->>p0: [31] 2.076 s SMB Trans2 Response, QUERY_FS_INFO
  p0->>p1: [32] 2.076 s SMB Tree Disconnect Request
  p1-->>p0: [33] 2.077 s SMB Tree Disconnect Response
  Note over p0,p1: 13 more frame(s) not drawn, 13 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 23]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 15
  "SMB" : 14
  "ARP" : 7
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:36 bytes:4376
  arp                                    frames:7 bytes:294
  ip                                     frames:29 bytes:4082
    tcp                                  frames:29 bytes:4082
      nbss                               frames:14 bytes:3060
        smb                              frames:14 bytes:3060
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.20.0.32           <-> 192.0.2.10                13 1959 bytes      16 2123 bytes      29 4082 bytes     0.039397000         2.0376
```

Packets (`tshark -n -r wan-fixed-challenge-smb1.pcap`):

```text
    1   0.000000 ca:0c:c3:d8:c7:60 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
    2   0.039331 ca:0c:c3:d8:c7:60 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.32
    3   0.039385 22:a7:e8:20:8f:4c → ca:0c:c3:d8:c7:60 ARP 42 192.0.2.10 is at 22:a7:e8:20:8f:4c
    4   0.039397   10.20.0.32 → 192.0.2.10   TCP 74 45838 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=854641154 TSecr=0 WS=1024
    5   0.039463 22:a7:e8:20:8f:4c → ff:ff:ff:ff:ff:ff ARP 42 Who has 10.20.0.32? Tell 192.0.2.10
    6   0.039482 ca:0c:c3:d8:c7:60 → 22:a7:e8:20:8f:4c ARP 42 10.20.0.32 is at ca:0c:c3:d8:c7:60
    7   0.039486   192.0.2.10 → 10.20.0.32   TCP 74 445 → 45838 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2617243935 TSecr=854641154 WS=1024
    8   0.039513   10.20.0.32 → 192.0.2.10   TCP 66 45838 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854641155 TSecr=2617243935
    9   0.039565   10.20.0.32 → 192.0.2.10   TCP 66 45838 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854641155 TSecr=2617243935
   10   0.040416   192.0.2.10 → 10.20.0.32   TCP 66 445 → 45838 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2617243936 TSecr=854641155
   11   0.040655   192.0.2.10 → 10.20.0.32   TCP 66 445 → 45838 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2617243936 TSecr=854641155
   12   0.040728   10.20.0.32 → 192.0.2.10   TCP 66 45838 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=854641156 TSecr=2617243936
   13   1.000347 ca:0c:c3:d8:c7:60 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   14   2.001327 ca:0c:c3:d8:c7:60 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   15   2.063950   10.20.0.32 → 192.0.2.10   TCP 74 45852 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=854643179 TSecr=0 WS=1024
   16   2.064004   192.0.2.10 → 10.20.0.32   TCP 74 445 → 45852 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2617245959 TSecr=854643179 WS=1024
   17   2.064026   10.20.0.32 → 192.0.2.10   TCP 66 45852 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854643179 TSecr=2617245959
   18   2.064161   10.20.0.32 → 192.0.2.10   SMB 132 Negotiate Protocol Request
   19   2.064164   192.0.2.10 → 10.20.0.32   TCP 66 445 → 45852 [ACK] Seq=1 Ack=67 Win=65536 Len=0 TSval=2617245959 TSecr=854643179
   20   2.066312   192.0.2.10 → 10.20.0.32   SMB 185 Negotiate Protocol Response
   21   2.066386   10.20.0.32 → 192.0.2.10   TCP 66 45852 → 445 [ACK] Seq=67 Ack=120 Win=64512 Len=0 TSval=854643181 TSecr=2617245961
   22   2.067486   10.20.0.32 → 192.0.2.10   SMB 226 Session Setup AndX Request, NTLMSSP_NEGOTIATE
   23   2.069734   192.0.2.10 → 10.20.0.32   SMB 348 Session Setup AndX Response, NTLMSSP_CHALLENGE, Error: STATUS_MORE_PROCESSING_REQUIRED
   24   2.069893   10.20.0.32 → 192.0.2.10   SMB 590 Session Setup AndX Request, NTLMSSP_AUTH, User: LAB\alice
   25   2.071665   192.0.2.10 → 10.20.0.32   SMB 158 Session Setup AndX Response
   26   2.071744   10.20.0.32 → 192.0.2.10   SMB 160 Tree Connect AndX Request, Path: \\192.0.2.10\PUBLIC
   27   2.072552   192.0.2.10 → 10.20.0.32   SMB 135 Tree Connect AndX Response
   28   2.072636   10.20.0.32 → 192.0.2.10   SMB 158 Trans2 Request, FIND_FIRST2, Pattern: \*
   29   2.075028   192.0.2.10 → 10.20.0.32   SMB 458 Trans2 Response, FIND_FIRST2, Files: . .. readme.txt
   30   2.075430   10.20.0.32 → 192.0.2.10   SMB 142 Trans2 Request, QUERY_FS_INFO, Query Full FS Size Info
   31   2.076249   192.0.2.10 → 10.20.0.32   SMB 158 Trans2 Response, QUERY_FS_INFO
   32   2.076321   10.20.0.32 → 192.0.2.10   SMB 105 Tree Disconnect Request
   33   2.076796   192.0.2.10 → 10.20.0.32   SMB 105 Tree Disconnect Response
   34   2.076837   10.20.0.32 → 192.0.2.10   TCP 66 45852 → 445 [FIN, ACK] Seq=1052 Ack=1086 Win=64512 Len=0 TSval=854643192 TSecr=2617245972
   35   2.076947   192.0.2.10 → 10.20.0.32   TCP 66 445 → 45852 [FIN, ACK] Seq=1086 Ack=1053 Win=65536 Len=0 TSval=2617245972 TSecr=854643192
   36   2.076982   10.20.0.32 → 192.0.2.10   TCP 66 45852 → 445 [ACK] Seq=1053 Ack=1087 Win=64512 Len=0 TSval=854643192 TSecr=2617245972
```

</details>

## Mechanism: Mechanism — SMB/NTLM forced authentication (T1187)

### In this trace

As fixed-challenge-smb1.pcap (SMB1/NT1, fixed challenge), private 10.20.0.32 -> outside 192.0.2.10.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as rogue impacket server 192.0.2.10 (outside)
  C->>S: SMB1 (NT1) negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (1122334455667788)
  C->>S: NTLMSSP AUTHENTICATE (private -> outside)
```

### References

- ATT&CK T1187 Forced Authentication — https://attack.mitre.org/techniques/T1187/
- impacket smbserver / ntlmrelayx — https://github.com/fortra/impacket
- MS-NLMP NTLM CHALLENGE (ServerChallenge) — https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb", "min": 1, "endpoints": 2},
  {"filter": "ntlmssp.messagetype == 2", "min": 1, "claim": "NTLMSSP CHALLENGE from the rogue SMB server (fake-WAN 192.0.2.10)"},
  {"filter": "ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88", "min": 1, "claim": "the fixed NTLM server challenge 1122334455667788 over SMB1 (NT1) (ATT&CK T1187)"},
  {"filter": "ip.src == 10.20.0.32 && ip.dst == 192.0.2.10 && ntlmssp.messagetype == 3", "min": 1, "claim": "the coerced client's NTLMSSP AUTHENTICATE goes from the RFC 1918 alias 10.20.0.32 to the fake-WAN server 192.0.2.10 (private -> outside)"},
  {"filter": "ip.src == 192.0.2.32 && tcp", "max": 0, "claim": "no TCP from the client's TEST-NET address: every session uses the RFC 1918 alias"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 36 frames (1..20000)
- PASS 'smb' matches 14 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'ntlmssp.messagetype == 2' matches 1 frame(s), expected 1..∞ [claim: NTLMSSP CHALLENGE from the rogue SMB server (fake-WAN 192.0.2.10)]
- PASS 'ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88' matches 1 frame(s), expected 1..∞ [claim: the fixed NTLM server challenge 1122334455667788 over SMB1 (NT1) (ATT&CK T1187)]
- PASS 'ip.src == 10.20.0.32 && ip.dst == 192.0.2.10 && ntlmssp.messagetype == 3' matches 1 frame(s), expected 1..∞ [claim: the coerced client's NTLMSSP AUTHENTICATE goes from the RFC 1918 alias 10.20.0.32 to the fake-WAN server 192.0.2.10 (private -> outside)]
- PASS 'ip.src == 192.0.2.32 && tcp' matches 0 frame(s), expected 0..0 [claim: no TCP from the client's TEST-NET address: every session uses the RFC 1918 alias]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode wan-fixed-challenge-smb1"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/wan-fixed-challenge-smb1.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/wan-fixed-challenge-smb1.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real smbclient + real impacket smbserver / Samba smbd; the NTLM challenge on the wire is the marker).
- **Server/client:** victim built from server-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0 smbserver + Samba smbd); generator built from client-image (Debian 12-slim, smbclient).
- **Stand-ins:** 192.0.2.10 = rogue/benign SMB server; 192.0.2.32 = coerced client. RFC 5737 TEST-NET for deterministic addressing.
- **Command:** `cyberlab run <lab> wan-fixed-challenge-smb1`
- **Environment:** `MODE=wan-fixed-challenge-smb1`, `PCAP=wan-fixed-challenge-smb1`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/wan-fixed-challenge-smb1.pcap host 192.0.2.32 or host 10.20.0.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim wan-fixed-challenge-smb1` |
| victim | built from `server-image/Dockerfile` | the image's default command |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| victim | `server-image/Dockerfile` | — | `—` | — | https://github.com/fortra/impacket |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-forced-auth-generator:latest` | `sha256:1d5f09d669ea` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-forced-auth-victim:latest` | `sha256:627ed60ad77d` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `f09b07685988165f…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `14c26824b7cbbf5c…` | same |
| [`client-image/run.sh`](../client-image/run.sh) | `ae787733e8c24386…` | same |
| [`server-image/Dockerfile`](../server-image/Dockerfile) | `7fb7992845b98019…` | same |
| [`server-image/entrypoint.sh`](../server-image/entrypoint.sh) | `8191f30228021304…` | same |
| [`server-image/smb.conf`](../server-image/smb.conf) | `717eb7766899dad6…` | same |
| [`server-image/smbcap.py`](../server-image/smbcap.py) | `7a9d97a60a07f067…` | same |

Generator output (last 15 lines of [`wan-fixed-challenge-smb1.generator.log`](wan-fixed-challenge-smb1.generator.log)):

```text
[gen]     inet 10.20.0.32/32 scope global eth0
[gen]        valid_lft forever preferred_lft forever
[gen] route 192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.32 
[gen] route 192.0.2.10 dev eth0 scope link src 10.20.0.32 
[gen] waiting for SMB server 192.0.2.10:445
[gen] server up after 1s
### smbclient SMB1 (NT1) -> rogue impacket smbserver (fixed challenge)
+ smbclient //192.0.2.10/PUBLIC -U LAB\alice%Passw0rd!Lab123 -m NT1 --option=client min protocol=NT1 --option=client max protocol=NT1 --option=client ipc min protocol=NT1 -c ls; quit
    .                                   D     4096  Sun Dec  6 00:26:19 2026
    ..                                  D     4096  Sun Dec  6 00:26:19 2026
    readme.txt                         AN       16  Sun Dec  6 00:26:19 2026
  
  		148529400 blocks of size 7680. 148529400 blocks available
  (rc=0)
[gen] mode wan-fixed-challenge-smb1 complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> wan-fixed-challenge-smb1` with the copy as `<lab-dir>`. It regenerates `out/wan-fixed-challenge-smb1.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
