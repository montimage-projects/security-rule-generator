# wan-benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:56:03Z; regenerate with: cyberlab doc <lab> wan-benign.pcap -->

The same client (10.20.0.32) to the internal Samba file server alias 10.20.0.20: private -> private, normal session + file read.

| | |
|---|---|
| Mission | Produce real SMB/NTLM forced-authentication traffic (T1187) from smbclient coerced to a rogue capture server, so the batch-2 forced-auth rules can be re-tested on real packets instead of crafted traces. |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `forced-auth` |
| Origin | **lab capture** |
| Created | 2026-12-06T00:28:06Z |
| Frames | 60 (ether, pcap) |
| Duration | 2.082201 seconds (first packet 2026-12-06 00:27:59.688203 UTC) |
| Size | 10233 bytes |
| SHA-256 | `e439790b7aad421227bc9b4ff03041fb9f755d36182b69d622c42102273c219d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `10.20.0.32`** talks to **Server `10.20.0.20`**. The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>10.20.0.32"]
    n1["Server<br/>10.20.0.20"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "29 frames" --> n1
  n1 -- "26 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -- "1 frame" --> n2
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `10.20.0.32` | `b6:6f:3e:36:dd:df` | — | 33 | 26 | `Roles:` line in mechanism.md |
| Server | `10.20.0.20` | `ea:32:04:b0:81:f5` | — | 27 | 29 | `Roles:` line in mechanism.md |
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

30 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>10.20.0.32
  participant p1 as Server<br/>10.20.0.20
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [2] 0.037 s ARP Who has 10.20.0.20? Tell 192.0.2.32
  p1-->>p0: [3] 0.037 s ARP 10.20.0.20 is at ea:32:04:b0:81:f5
  p0->>p1: [4] 0.037 s TCP 33562 → 445 [SYN]
  p1-->>p2: [5] 0.037 s ARP Who has 10.20.0.32? Tell 192.0.2.10
  p0->>p1: [6] 0.037 s ARP 10.20.0.32 is at b6:6f:3e:36:dd:df
  p0->>p2: [13] 1.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [14] 2.002 s ARP ARP Announcement for 192.0.2.32
  p0->>p1: [15] 2.062 s TCP 33576 → 445 [SYN]
  p0->>p1: [18] 2.062 s SMB2 Negotiate Protocol Request
  p1-->>p0: [20] 2.066 s SMB2 Negotiate Protocol Response
  p0->>p1: [22] 2.067 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [23] 2.067 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [24] 2.067 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\labu…
  p1-->>p0: [25] 2.076 s SMB2 Session Setup Response
  p0->>p1: [26] 2.076 s SMB2 Tree Connect Request Tree: \\10.20.0.20\IPC$
  p1-->>p0: [27] 2.076 s SMB2 Tree Connect Response
  p0->>p1: [28] 2.076 s SMB2 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \10.20…
  p1-->>p0: [29] 2.076 s SMB2 Ioctl Response, Error: STATUS_NOT_FOUND
  p0->>p1: [30] 2.076 s SMB2 Tree Disconnect Request
  p1-->>p0: [31] 2.076 s SMB2 Tree Disconnect Response
  p0->>p1: [32] 2.076 s SMB2 Tree Connect Request Tree: \\10.20.0.20\public
  p1-->>p0: [33] 2.077 s SMB2 Tree Connect Response
  p0->>p1: [34] 2.077 s SMB2 Create Request File:
  p1-->>p0: [35] 2.078 s SMB2 Create Response File:
  p0->>p1: [36] 2.078 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [37] 2.078 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [38] 2.078 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [39] 2.078 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [40] 2.078 s SMB2 Close Request File:
  Note over p0,p1: 30 more frame(s) not drawn, 13 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 38
  "TCP" : 15
  "ARP" : 7
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:9249
  arp                                    frames:7 bytes:294
  ip                                     frames:53 bytes:8955
    tcp                                  frames:53 bytes:8955
      nbss                               frames:38 bytes:7933
        smb2                             frames:38 bytes:7933
          data                           frames:1 bytes:166
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.20.0.32           <-> 10.20.0.20                25 4426 bytes      28 4529 bytes      53 8955 bytes     0.037433000         2.0448
```

Packets (first 40 of 60) (`tshark -n -r wan-benign.pcap`):

```text
    1   0.000000 b6:6f:3e:36:dd:df → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
    2   0.037363 b6:6f:3e:36:dd:df → ff:ff:ff:ff:ff:ff ARP 42 Who has 10.20.0.20? Tell 192.0.2.32
    3   0.037413 ea:32:04:b0:81:f5 → b6:6f:3e:36:dd:df ARP 42 10.20.0.20 is at ea:32:04:b0:81:f5
    4   0.037433   10.20.0.32 → 10.20.0.20   TCP 74 33562 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=354313166 TSecr=0 WS=1024
    5   0.037478 ea:32:04:b0:81:f5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 10.20.0.32? Tell 192.0.2.10
    6   0.037500 b6:6f:3e:36:dd:df → ea:32:04:b0:81:f5 ARP 42 10.20.0.32 is at b6:6f:3e:36:dd:df
    7   0.037502   10.20.0.20 → 10.20.0.32   TCP 74 445 → 33562 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3201508688 TSecr=354313166 WS=1024
    8   0.037542   10.20.0.32 → 10.20.0.20   TCP 66 33562 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=354313167 TSecr=3201508688
    9   0.037604   10.20.0.32 → 10.20.0.20   TCP 66 33562 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=354313167 TSecr=3201508688
   10   0.038346   10.20.0.20 → 10.20.0.32   TCP 66 445 → 33562 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=3201508689 TSecr=354313167
   11   0.041944   10.20.0.20 → 10.20.0.32   TCP 66 445 → 33562 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=3201508692 TSecr=354313167
   12   0.042012   10.20.0.32 → 10.20.0.20   TCP 66 33562 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=354313171 TSecr=3201508692
   13   1.000401 b6:6f:3e:36:dd:df → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   14   2.001502 b6:6f:3e:36:dd:df → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   15   2.062100   10.20.0.32 → 10.20.0.20   TCP 74 33576 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=354315191 TSecr=0 WS=1024
   16   2.062121   10.20.0.20 → 10.20.0.32   TCP 74 445 → 33576 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3201510712 TSecr=354315191 WS=1024
   17   2.062132   10.20.0.32 → 10.20.0.20   TCP 66 33576 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=354315191 TSecr=3201510712
   18   2.062195   10.20.0.32 → 10.20.0.20   SMB2 298 Negotiate Protocol Request
   19   2.062198   10.20.0.20 → 10.20.0.32   TCP 66 445 → 33576 [ACK] Seq=1 Ack=233 Win=65536 Len=0 TSval=3201510712 TSecr=354315191
   20   2.066070   10.20.0.20 → 10.20.0.32   SMB2 338 Negotiate Protocol Response
   21   2.066137   10.20.0.32 → 10.20.0.20   TCP 66 33576 → 445 [ACK] Seq=233 Ack=273 Win=64512 Len=0 TSval=354315195 TSecr=3201510716
   22   2.066836   10.20.0.32 → 10.20.0.20   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
   23   2.067249   10.20.0.20 → 10.20.0.32   SMB2 309 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   24   2.067352   10.20.0.32 → 10.20.0.20   SMB2 592 Session Setup Request, NTLMSSP_AUTH, User: LAB\labuser
   25   2.075563   10.20.0.20 → 10.20.0.32   SMB2 171 Session Setup Response
   26   2.075644   10.20.0.32 → 10.20.0.20   SMB2 176 Tree Connect Request Tree: \\10.20.0.20\IPC$
   27   2.076097   10.20.0.20 → 10.20.0.32   SMB2 150 Tree Connect Response
   28   2.076129   10.20.0.32 → 10.20.0.20   SMB2 230 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \10.20.0.20\public
   29   2.076257   10.20.0.20 → 10.20.0.32   SMB2 143 Ioctl Response, Error: STATUS_NOT_FOUND
   30   2.076287   10.20.0.32 → 10.20.0.20   SMB2 138 Tree Disconnect Request
   31   2.076406   10.20.0.20 → 10.20.0.32   SMB2 138 Tree Disconnect Response
   32   2.076438   10.20.0.32 → 10.20.0.20   SMB2 180 Tree Connect Request Tree: \\10.20.0.20\public
   33   2.076992   10.20.0.20 → 10.20.0.32   SMB2 150 Tree Connect Response
   34   2.077052   10.20.0.32 → 10.20.0.20   SMB2 191 Create Request File: 
   35   2.077835   10.20.0.20 → 10.20.0.32   SMB2 222 Create Response File: 
   36   2.077878   10.20.0.32 → 10.20.0.20   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   37   2.078122   10.20.0.20 → 10.20.0.32   SMB2 490 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   38   2.078255   10.20.0.32 → 10.20.0.20   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   39   2.078302   10.20.0.20 → 10.20.0.32   SMB2 143 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   40   2.078334   10.20.0.32 → 10.20.0.20   SMB2 158 Close Request File:
… 20 more
```

</details>

## Mechanism: Mechanism — SMB/NTLM forced authentication (T1187)

### In this trace

The same client (10.20.0.32) to the real Samba file server on the internal alias 10.20.0.20: a normal SMB2 session, listing and file read with Samba's random challenge. Private -> private; nothing goes to 192.0.2.10.

```mermaid
sequenceDiagram
  participant C as smbclient 10.20.0.32 (internal)
  participant F as Samba smbd 10.20.0.20 (internal file server)
  C->>F: SMB2 negotiate, session setup (NTLMSSP)
  F-->>C: NTLMSSP CHALLENGE (random)
  C->>F: AUTHENTICATE, tree connect, read readme.txt
```

### References

- ATT&CK T1187 Forced Authentication — https://attack.mitre.org/techniques/T1187/
- impacket smbserver / ntlmrelayx — https://github.com/fortra/impacket
- MS-NLMP NTLM CHALLENGE (ServerChallenge) — https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb2", "min": 1, "endpoints": 2, "claim": "normal SMB session to the internal Samba file server"},
  {"filter": "ip.src == 10.20.0.32 && ip.dst == 10.20.0.20 && ntlmssp.messagetype == 3", "min": 1, "claim": "the client authenticates from 10.20.0.32 to the internal file server 10.20.0.20 (private -> private)"},
  {"filter": "ip.addr == 192.0.2.10 && tcp", "max": 0, "claim": "no session to the fake-WAN server"},
  {"filter": "ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88 || ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa", "max": 0, "claim": "no fixed-challenge rogue server in benign traffic"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..20000)
- PASS 'smb2' matches 38 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2 [claim: normal SMB session to the internal Samba file server]
- PASS 'ip.src == 10.20.0.32 && ip.dst == 10.20.0.20 && ntlmssp.messagetype == 3' matches 1 frame(s), expected 1..∞ [claim: the client authenticates from 10.20.0.32 to the internal file server 10.20.0.20 (private -> private)]
- PASS 'ip.addr == 192.0.2.10 && tcp' matches 0 frame(s), expected 0..0 [claim: no session to the fake-WAN server]
- PASS 'ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88 || ntlmssp.ntlmserverchallenge == aa:aa:aa:aa:aa:aa:aa:aa' matches 0 frame(s), expected 0..0 [claim: no fixed-challenge rogue server in benign traffic]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode wan-benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/wan-benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/wan-benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real smbclient + real impacket smbserver / Samba smbd; the NTLM challenge on the wire is the marker).
- **Server/client:** victim built from server-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0 smbserver + Samba smbd); generator built from client-image (Debian 12-slim, smbclient).
- **Stand-ins:** 192.0.2.10 = rogue/benign SMB server; 192.0.2.32 = coerced client. RFC 5737 TEST-NET for deterministic addressing.
- **Command:** `cyberlab run <lab> wan-benign`
- **Environment:** `MODE=wan-benign`, `PCAP=wan-benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/wan-benign.pcap host 192.0.2.32 or host 10.20.0.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim wan-benign` |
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

Generator output (last 15 lines of [`wan-benign.generator.log`](wan-benign.generator.log)):

```text
[gen]        valid_lft forever preferred_lft forever
[gen] route 10.20.0.20 dev eth0 scope link src 10.20.0.32 
[gen] route 192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.32 
[gen] waiting for SMB server 10.20.0.20:445
[gen] server up after 1s
### benign smbclient -> Samba file server (valid labuser, normal session + file read)
+ smbclient //10.20.0.20/public -U LAB\labuser%Passw0rd!Lab123 -m SMB3 -c ls; get readme.txt /tmp/r.txt; quit
  getting file \readme.txt of size 16 as /tmp/r.txt (5.2 KiloBytes/sec) (average 5.2 KiloBytes/sec)
    .                                   D        0  Sun Dec  6 00:26:19 2026
    ..                                  D        0  Sun Dec  6 00:26:19 2026
    readme.txt                          N       16  Sun Dec  6 00:26:19 2026
  
  		3937374564 blocks of size 1024. 1850311020 blocks available
  (rc=0)
[gen] mode wan-benign complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> wan-benign` with the copy as `<lab-dir>`. It regenerates `out/wan-benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
