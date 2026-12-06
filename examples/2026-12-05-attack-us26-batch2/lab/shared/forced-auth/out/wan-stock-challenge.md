# wan-stock-challenge.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:56:03Z; regenerate with: cyberlab doc <lab> wan-stock-challenge.pcap -->

Smbclient SMB2 from the RFC 1918 alias 10.20.0.32 -> STOCK impacket 0.12.0 smbserver.py -smb2support on the fake-WAN 192.0.2.10 (no challenge option: SimpleSMBServer's default 'A'*16 hex = serverChallenge 0xAA x8). Private -> outside. [MMT 362 / Snort 1091335 AA branch / Suricata 1092380].

| | |
|---|---|
| Mission | Produce real SMB/NTLM forced-authentication traffic (T1187) from smbclient coerced to a rogue capture server, so the batch-2 forced-auth rules can be re-tested on real packets instead of crafted traces. |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `forced-auth` |
| Origin | **lab capture** |
| Created | 2026-12-06T00:27:07Z |
| Frames | 45 (ether, pcap) |
| Duration | 2.096521 seconds (first packet 2026-12-06 00:26:49.928194 UTC) |
| Size | 7068 bytes |
| SHA-256 | `2aa7b9c9082b54f4d888a0189805f280a0826d159f5b794d8885705f7e24d581` |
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
  n0 -- "22 frames" --> n1
  n1 -- "18 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -- "1 frame" --> n2
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.20.0.32` | `fa:39:ce:5b:34:18` | — | 26 | 18 | `Roles:` line in mechanism.md |
| Server | `192.0.2.10` | `ba:b7:18:1e:ec:73` | `victim` (built from `server-image/`) | 19 | 22 | `Roles:` line in mechanism.md |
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

30 of 45 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.20.0.32
  participant p1 as Server<br/>192.0.2.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [2] 0.043 s ARP Who has 192.0.2.10? Tell 192.0.2.32
  p1-->>p0: [3] 0.043 s ARP 192.0.2.10 is at ba:b7:18:1e:ec:73
  p0->>p1: [4] 0.043 s TCP 51474 → 445 [SYN]
  p1-->>p2: [5] 0.043 s ARP Who has 10.20.0.32? Tell 192.0.2.10
  p0->>p1: [6] 0.043 s ARP 10.20.0.32 is at fa:39:ce:5b:34:18
  p0->>p2: [12] 1.002 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [13] 2.001 s ARP ARP Announcement for 192.0.2.32
  p0->>p1: [14] 2.085 s TCP 43492 → 445 [SYN]
  p0->>p1: [17] 2.085 s SMB2 Negotiate Protocol Request
  p1-->>p0: [19] 2.087 s SMB2 Negotiate Protocol Response
  p0->>p1: [21] 2.088 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [22] 2.089 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [23] 2.089 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
  p1-->>p0: [24] 2.090 s SMB2 Session Setup Response
  p0->>p1: [25] 2.090 s SMB2 Tree Connect Request Tree: \\192.0.2.10\PUBLIC
  p1-->>p0: [26] 2.090 s SMB2 Tree Connect Response
  p0->>p1: [27] 2.090 s SMB2 Create Request File:
  p1-->>p0: [28] 2.091 s SMB2 Create Response File:
  p0->>p1: [29] 2.091 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [30] 2.092 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [31] 2.092 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [32] 2.092 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [33] 2.092 s SMB2 Close Request File:
  p1-->>p0: [34] 2.093 s SMB2 Close Response
  p0->>p1: [35] 2.093 s SMB2 Create Request File:
  p1-->>p0: [36] 2.093 s SMB2 Create Response File:
  p0->>p1: [37] 2.093 s SMB2 GetInfo Request FS_INFO/FileFsSizeInformation File:
  p1-->>p0: [38] 2.094 s SMB2 GetInfo Response
  p0->>p1: [39] 2.094 s SMB2 Close Request File:
  Note over p0,p1: 15 more frame(s) not drawn, 12 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 24
  "TCP" : 14
  "ARP" : 7
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:45 bytes:6324
  arp                                    frames:7 bytes:294
  ip                                     frames:38 bytes:6030
    tcp                                  frames:38 bytes:6030
      nbss                               frames:24 bytes:5074
        smb2                             frames:24 bytes:5074
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.20.0.32           <-> 192.0.2.10                17 2767 bytes      21 3263 bytes      38 6030 bytes     0.042747000         2.0538
```

Packets (first 40 of 45) (`tshark -n -r wan-stock-challenge.pcap`):

```text
    1   0.000000 fa:39:ce:5b:34:18 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
    2   0.042648 fa:39:ce:5b:34:18 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.32
    3   0.042733 ba:b7:18:1e:ec:73 → fa:39:ce:5b:34:18 ARP 42 192.0.2.10 is at ba:b7:18:1e:ec:73
    4   0.042747   10.20.0.32 → 192.0.2.10   TCP 74 51474 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=854617887 TSecr=0 WS=1024
    5   0.042787 ba:b7:18:1e:ec:73 → ff:ff:ff:ff:ff:ff ARP 42 Who has 10.20.0.32? Tell 192.0.2.10
    6   0.042800 fa:39:ce:5b:34:18 → ba:b7:18:1e:ec:73 ARP 42 10.20.0.32 is at fa:39:ce:5b:34:18
    7   0.042803   192.0.2.10 → 10.20.0.32   TCP 74 445 → 51474 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2617220667 TSecr=854617887 WS=1024
    8   0.042825   10.20.0.32 → 192.0.2.10   TCP 66 51474 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854617887 TSecr=2617220667
    9   0.042875   10.20.0.32 → 192.0.2.10   TCP 66 51474 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854617887 TSecr=2617220667
   10   0.044172   192.0.2.10 → 10.20.0.32   TCP 66 445 → 51474 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2617220668 TSecr=854617887
   11   0.044234   10.20.0.32 → 192.0.2.10   TCP 66 51474 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=854617888 TSecr=2617220668
   12   1.001562 fa:39:ce:5b:34:18 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   13   2.000813 fa:39:ce:5b:34:18 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   14   2.084567   10.20.0.32 → 192.0.2.10   TCP 74 43492 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=854619929 TSecr=0 WS=1024
   15   2.084607   192.0.2.10 → 10.20.0.32   TCP 74 445 → 43492 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2617222709 TSecr=854619929 WS=1024
   16   2.084618   10.20.0.32 → 192.0.2.10   TCP 66 43492 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=854619929 TSecr=2617222709
   17   2.085297   10.20.0.32 → 192.0.2.10   SMB2 298 Negotiate Protocol Request
   18   2.085305   192.0.2.10 → 10.20.0.32   TCP 66 445 → 43492 [ACK] Seq=1 Ack=233 Win=65536 Len=0 TSval=2617222709 TSecr=854619929
   19   2.086664   192.0.2.10 → 10.20.0.32   SMB2 228 Negotiate Protocol Response
   20   2.086680   10.20.0.32 → 192.0.2.10   TCP 66 43492 → 445 [ACK] Seq=233 Ack=163 Win=64512 Len=0 TSval=854619931 TSecr=2617222711
   21   2.087651   10.20.0.32 → 192.0.2.10   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
   22   2.088819   192.0.2.10 → 10.20.0.32   SMB2 341 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   23   2.088971   10.20.0.32 → 192.0.2.10   SMB2 596 Session Setup Request, NTLMSSP_AUTH, User: LAB\alice
   24   2.089712   192.0.2.10 → 10.20.0.32   SMB2 151 Session Setup Response
   25   2.089958   10.20.0.32 → 192.0.2.10   SMB2 180 Tree Connect Request Tree: \\192.0.2.10\PUBLIC
   26   2.090273   192.0.2.10 → 10.20.0.32   SMB2 150 Tree Connect Response
   27   2.090312   10.20.0.32 → 192.0.2.10   SMB2 191 Create Request File: 
   28   2.090830   192.0.2.10 → 10.20.0.32   SMB2 223 Create Response File: 
   29   2.090856   10.20.0.32 → 192.0.2.10   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   30   2.091761   192.0.2.10 → 10.20.0.32   SMB2 270 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   31   2.091865   10.20.0.32 → 192.0.2.10   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   32   2.092449   192.0.2.10 → 10.20.0.32   SMB2 143 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   33   2.092472   10.20.0.32 → 192.0.2.10   SMB2 158 Close Request File: 
   34   2.092725   192.0.2.10 → 10.20.0.32   SMB2 194 Close Response
   35   2.092760   10.20.0.32 → 192.0.2.10   SMB2 191 Create Request File: 
   36   2.093162   192.0.2.10 → 10.20.0.32   SMB2 223 Create Response File: 
   37   2.093190   10.20.0.32 → 192.0.2.10   SMB2 175 GetInfo Request FS_INFO/FileFsSizeInformation File: 
   38   2.093527   192.0.2.10 → 10.20.0.32   SMB2 166 GetInfo Response
   39   2.093547   10.20.0.32 → 192.0.2.10   SMB2 158 Close Request File: 
   40   2.095657   192.0.2.10 → 10.20.0.32   SMB2 194 Close Response
… 5 more
```

</details>

## Mechanism: Mechanism — SMB/NTLM forced authentication (T1187)

### In this trace

The coerced client sends from its internal RFC 1918 address 10.20.0.32 to the stock impacket 0.12.0 `smbserver.py -smb2support PUBLIC /srv/public` on the outside address 192.0.2.10 (no challenge option). `SimpleSMBServer` writes config `challenge = "A"*16`, which `processConfigFile` unhexlifies, so the wire value is serverChallenge 0xAA x8 (aa:aa:aa:aa:aa:aa:aa:aa), not the "4141414141414141" the example's comment claims.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as stock impacket smbserver.py 192.0.2.10 (outside)
  C->>S: SMB2 negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (serverChallenge = aa aa aa aa aa aa aa aa)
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
  {"filter": "smb2", "min": 1, "endpoints": 2},
  {"filter": "ntlmssp.messagetype == 2", "min": 1, "claim": "NTLMSSP CHALLENGE from the rogue SMB server (fake-WAN 192.0.2.10)"},
  {"filter": "ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa", "min": 1, "claim": "stock impacket 0.12.0 smbserver.py default challenge: SimpleSMBServer sets challenge 'A'*16 hex = 0xAA x8 on the wire"},
  {"filter": "ip.src == 10.20.0.32 && ip.dst == 192.0.2.10 && ntlmssp.messagetype == 3", "min": 1, "claim": "the coerced client's NTLMSSP AUTHENTICATE goes from the RFC 1918 alias 10.20.0.32 to the fake-WAN server 192.0.2.10 (private -> outside)"},
  {"filter": "ip.src == 192.0.2.32 && tcp", "max": 0, "claim": "no TCP from the client's TEST-NET address: every session uses the RFC 1918 alias"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 45 frames (1..20000)
- PASS 'smb2' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'ntlmssp.messagetype == 2' matches 1 frame(s), expected 1..∞ [claim: NTLMSSP CHALLENGE from the rogue SMB server (fake-WAN 192.0.2.10)]
- PASS 'ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa' matches 1 frame(s), expected 1..∞ [claim: stock impacket 0.12.0 smbserver.py default challenge: SimpleSMBServer sets challenge 'A'*16 hex = 0xAA x8 on the wire]
- PASS 'ip.src == 10.20.0.32 && ip.dst == 192.0.2.10 && ntlmssp.messagetype == 3' matches 1 frame(s), expected 1..∞ [claim: the coerced client's NTLMSSP AUTHENTICATE goes from the RFC 1918 alias 10.20.0.32 to the fake-WAN server 192.0.2.10 (private -> outside)]
- PASS 'ip.src == 192.0.2.32 && tcp' matches 0 frame(s), expected 0..0 [claim: no TCP from the client's TEST-NET address: every session uses the RFC 1918 alias]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode wan-stock-challenge"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/wan-stock-challenge.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/wan-stock-challenge.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real smbclient + real impacket smbserver / Samba smbd; the NTLM challenge on the wire is the marker).
- **Server/client:** victim built from server-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0 smbserver + Samba smbd); generator built from client-image (Debian 12-slim, smbclient).
- **Stand-ins:** 192.0.2.10 = rogue/benign SMB server; 192.0.2.32 = coerced client. RFC 5737 TEST-NET for deterministic addressing.
- **Command:** `cyberlab run <lab> wan-stock-challenge`
- **Environment:** `MODE=wan-stock-challenge`, `PCAP=wan-stock-challenge`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/wan-stock-challenge.pcap host 192.0.2.32 or host 10.20.0.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim wan-stock-challenge` |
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

Generator output (last 15 lines of [`wan-stock-challenge.generator.log`](wan-stock-challenge.generator.log)):

```text
[gen]     inet 192.0.2.32/24 brd 192.0.2.255 scope global eth0
[gen]        valid_lft forever preferred_lft forever
[gen]     inet 10.20.0.32/32 scope global eth0
[gen]        valid_lft forever preferred_lft forever
[gen] route 192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.32 
[gen] route 192.0.2.10 dev eth0 scope link src 10.20.0.32 
[gen] waiting for SMB server 192.0.2.10:445
[gen] server up after 1s
### smbclient SMB2 -> stock impacket smbserver.py -smb2support (default challenge)
+ smbclient //192.0.2.10/PUBLIC -U LAB\alice%Passw0rd!Lab123 -m SMB3 -c ls; quit
    readme.txt                         AN       16  Sun Dec  6 00:26:19 2026
  
  		148529400 blocks of size 1024. 14851044 blocks available
  (rc=0)
[gen] mode wan-stock-challenge complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> wan-stock-challenge` with the copy as `<lab-dir>`. It regenerates `out/wan-stock-challenge.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
