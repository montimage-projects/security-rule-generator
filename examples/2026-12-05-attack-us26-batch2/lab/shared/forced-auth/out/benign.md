# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:56:03Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Smbclient -> real Samba file server, valid labuser, normal session + file read (random challenge, no rogue marker).

| | |
|---|---|
| Mission | Produce real SMB/NTLM forced-authentication traffic (T1187) from smbclient coerced to a rogue capture server, so the batch-2 forced-auth rules can be re-tested on real packets instead of crafted traces. |
| Standards | [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `forced-auth` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:51:45Z |
| Frames | 58 (ether, pcap) |
| Duration | 2.098633 seconds (first packet 2026-12-05 23:51:38.185136 UTC) |
| Size | 10117 bytes |
| SHA-256 | `b18c5530559583e612b245e4359ce31571a22f961eed849f8989bb0a0e02ceaa` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `192.0.2.32`** (lab service `generator`, built from `client-image/`) talks to **Server `192.0.2.10`** (lab service `victim`, built from `server-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>192.0.2.32<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>192.0.2.10<br/>service victim<br/>built from server-image/"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "28 frames" --> n1
  n1 -- "26 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `192.0.2.32` | `9e:27:b4:17:9f:61` | `generator` (built from `client-image/`) | 32 | 26 | Docker, while the lab ran |
| Server | `192.0.2.10` | `c6:13:6d:b4:07:4d` | `victim` (built from `server-image/`) | 26 | 28 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 4 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `192.0.2.10` (`victim`), `192.0.2.32` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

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
- **Requested:** 2026-12-06: issue #91 Linux-only evidence refresh — created lab; added fixed-challenge, fixed-challenge-smb1, random-challenge, benign.

### Exchange

30 of 58 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>192.0.2.32
  participant p1 as Server<br/>192.0.2.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [2] 0.040 s ARP Who has 192.0.2.10? Tell 192.0.2.32
  p1-->>p0: [3] 0.040 s ARP 192.0.2.10 is at c6:13:6d:b4:07:4d
  p0->>p1: [4] 0.040 s TCP 50004 → 445 [SYN]
  p0->>p2: [11] 1.001 s ARP ARP Announcement for 192.0.2.32
  p0->>p2: [12] 2.000 s ARP ARP Announcement for 192.0.2.32
  p0->>p1: [13] 2.082 s TCP 50020 → 445 [SYN]
  p0->>p1: [16] 2.082 s SMB2 Negotiate Protocol Request
  p1-->>p0: [18] 2.087 s SMB2 Negotiate Protocol Response
  p0->>p1: [20] 2.088 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [21] 2.088 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [22] 2.088 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB\labu…
  p1-->>p0: [23] 2.093 s SMB2 Session Setup Response
  p0->>p1: [24] 2.093 s SMB2 Tree Connect Request Tree: \\192.0.2.10\IPC$
  p1-->>p0: [25] 2.094 s SMB2 Tree Connect Response
  p0->>p1: [26] 2.094 s SMB2 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \192.0…
  p1-->>p0: [27] 2.094 s SMB2 Ioctl Response, Error: STATUS_NOT_FOUND
  p0->>p1: [28] 2.094 s SMB2 Tree Disconnect Request
  p1-->>p0: [29] 2.094 s SMB2 Tree Disconnect Response
  p0->>p1: [30] 2.094 s SMB2 Tree Connect Request Tree: \\192.0.2.10\public
  p1-->>p0: [31] 2.094 s SMB2 Tree Connect Response
  p0->>p1: [32] 2.094 s SMB2 Create Request File:
  p1-->>p0: [33] 2.095 s SMB2 Create Response File:
  p0->>p1: [34] 2.095 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [35] 2.095 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [36] 2.095 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [37] 2.095 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [38] 2.095 s SMB2 Close Request File:
  p1-->>p0: [39] 2.095 s SMB2 Close Response
  p0->>p1: [40] 2.095 s SMB2 Create Request File:
  Note over p0,p1: 28 more frame(s) not drawn, 13 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 47]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 38
  "TCP" : 15
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:58 bytes:9165
  arp                                    frames:5 bytes:210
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
192.0.2.32           <-> 192.0.2.10                25 4426 bytes      28 4529 bytes      53 8955 bytes     0.039898000         2.0587
```

Packets (first 40 of 58) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 9e:27:b4:17:9f:61 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
    2   0.039854 9e:27:b4:17:9f:61 → ff:ff:ff:ff:ff:ff ARP 42 Who has 192.0.2.10? Tell 192.0.2.32
    3   0.039889 c6:13:6d:b4:07:4d → 9e:27:b4:17:9f:61 ARP 42 192.0.2.10 is at c6:13:6d:b4:07:4d
    4   0.039898   192.0.2.32 → 192.0.2.10   TCP 74 50004 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3470944070 TSecr=0 WS=1024
    5   0.039921   192.0.2.10 → 192.0.2.32   TCP 74 445 → 50004 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1069295633 TSecr=3470944070 WS=1024
    6   0.039961   192.0.2.32 → 192.0.2.10   TCP 66 50004 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3470944070 TSecr=1069295633
    7   0.040012   192.0.2.32 → 192.0.2.10   TCP 66 50004 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3470944070 TSecr=1069295633
    8   0.040412   192.0.2.10 → 192.0.2.32   TCP 66 445 → 50004 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1069295634 TSecr=3470944070
    9   0.043753   192.0.2.10 → 192.0.2.32   TCP 66 445 → 50004 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1069295637 TSecr=3470944070
   10   0.043787   192.0.2.32 → 192.0.2.10   TCP 66 50004 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3470944074 TSecr=1069295637
   11   1.001275 9e:27:b4:17:9f:61 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   12   2.000496 9e:27:b4:17:9f:61 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 192.0.2.32
   13   2.081863   192.0.2.32 → 192.0.2.10   TCP 74 50020 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3470946112 TSecr=0 WS=1024
   14   2.081886   192.0.2.10 → 192.0.2.32   TCP 74 445 → 50020 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1069297675 TSecr=3470946112 WS=1024
   15   2.081900   192.0.2.32 → 192.0.2.10   TCP 66 50020 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3470946112 TSecr=1069297675
   16   2.081980   192.0.2.32 → 192.0.2.10   SMB2 298 Negotiate Protocol Request
   17   2.081985   192.0.2.10 → 192.0.2.32   TCP 66 445 → 50020 [ACK] Seq=1 Ack=233 Win=65536 Len=0 TSval=1069297675 TSecr=3470946112
   18   2.086957   192.0.2.10 → 192.0.2.32   SMB2 338 Negotiate Protocol Response
   19   2.086999   192.0.2.32 → 192.0.2.10   TCP 66 50020 → 445 [ACK] Seq=233 Ack=273 Win=64512 Len=0 TSval=3470946117 TSecr=1069297680
   20   2.087995   192.0.2.32 → 192.0.2.10   SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
   21   2.088301   192.0.2.10 → 192.0.2.32   SMB2 309 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   22   2.088446   192.0.2.32 → 192.0.2.10   SMB2 592 Session Setup Request, NTLMSSP_AUTH, User: LAB\labuser
   23   2.093295   192.0.2.10 → 192.0.2.32   SMB2 171 Session Setup Response
   24   2.093352   192.0.2.32 → 192.0.2.10   SMB2 176 Tree Connect Request Tree: \\192.0.2.10\IPC$
   25   2.093590   192.0.2.10 → 192.0.2.32   SMB2 150 Tree Connect Response
   26   2.093617   192.0.2.32 → 192.0.2.10   SMB2 230 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \192.0.2.10\public
   27   2.093661   192.0.2.10 → 192.0.2.32   SMB2 143 Ioctl Response, Error: STATUS_NOT_FOUND
   28   2.093682   192.0.2.32 → 192.0.2.10   SMB2 138 Tree Disconnect Request
   29   2.093733   192.0.2.10 → 192.0.2.32   SMB2 138 Tree Disconnect Response
   30   2.093750   192.0.2.32 → 192.0.2.10   SMB2 180 Tree Connect Request Tree: \\192.0.2.10\public
   31   2.094076   192.0.2.10 → 192.0.2.32   SMB2 150 Tree Connect Response
   32   2.094118   192.0.2.32 → 192.0.2.10   SMB2 191 Create Request File: 
   33   2.094599   192.0.2.10 → 192.0.2.32   SMB2 222 Create Response File: 
   34   2.094619   192.0.2.32 → 192.0.2.10   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   35   2.094775   192.0.2.10 → 192.0.2.32   SMB2 490 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   36   2.094941   192.0.2.32 → 192.0.2.10   SMB2 168 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   37   2.094961   192.0.2.10 → 192.0.2.32   SMB2 143 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIND_ID_BOTH_DIRECTORY_INFO Pattern: *
   38   2.094979   192.0.2.32 → 192.0.2.10   SMB2 158 Close Request File: 
   39   2.095016   192.0.2.10 → 192.0.2.32   SMB2 194 Close Response
   40   2.095050   192.0.2.32 → 192.0.2.10   SMB2 191 Create Request File:
… 18 more
```

</details>

## Mechanism: Mechanism — SMB/NTLM forced authentication (T1187)

### In this trace

smbclient to the real Samba file server with a valid labuser account: a normal SMB2 session, directory listing and file read, with the server's own random challenge. No fixed-challenge marker.

### References

- ATT&CK T1187 Forced Authentication — https://attack.mitre.org/techniques/T1187/
- impacket smbserver / ntlmrelayx — https://github.com/fortra/impacket
- MS-NLMP NTLM CHALLENGE (ServerChallenge) — https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb2", "min": 1, "endpoints": 2, "claim": "normal SMB session to the Samba file server"},
  {"filter": "ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88", "max": 0, "claim": "no fixed-challenge rogue server in benign traffic"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 58 frames (1..20000)
- PASS 'smb2' matches 38 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2 [claim: normal SMB session to the Samba file server]
- PASS 'ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88' matches 0 frame(s), expected 0..0 [claim: no fixed-challenge rogue server in benign traffic]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real smbclient + real impacket smbserver / Samba smbd; the NTLM challenge on the wire is the marker).
- **Server/client:** victim built from server-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0 smbserver + Samba smbd); generator built from client-image (Debian 12-slim, smbclient).
- **Stand-ins:** 192.0.2.10 = rogue/benign SMB server; 192.0.2.32 = coerced client. RFC 5737 TEST-NET for deterministic addressing.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap host 192.0.2.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim benign` |
| victim | built from `server-image/Dockerfile` | the image's default command |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| victim | `server-image/Dockerfile` | — | `—` | — | https://github.com/fortra/impacket |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-forced-auth-victim:latest` | `sha256:09b4b17d75d1` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-forced-auth-generator:latest` | `sha256:d09cc162b699` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3cbfed0100d2757d…` | **changed** |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `4490c4212c77eae0…` | **changed** |
| [`client-image/run.sh`](../client-image/run.sh) | `0ecc3e0602ab46e7…` | **changed** |
| [`server-image/Dockerfile`](../server-image/Dockerfile) | `c12fee7c8e68230b…` | **changed** |
| [`server-image/entrypoint.sh`](../server-image/entrypoint.sh) | `565f7d458730d7e2…` | **changed** |
| [`server-image/smb.conf`](../server-image/smb.conf) | `717eb7766899dad6…` | same |
| [`server-image/smbcap.py`](../server-image/smbcap.py) | `7a9d97a60a07f067…` | same |

> Some inputs changed after this trace was generated (a later request edited the lab). Restore the recorded versions before reproducing it byte for byte, or expect the differences those edits make.

Generator output (last 12 lines of [`benign.generator.log`](benign.generator.log)):

```text
[gen] waiting for SMB server 192.0.2.10:445
[gen] server up after 1s
### benign smbclient -> Samba file server (valid labuser, normal session + file read)
+ smbclient //192.0.2.10/public -U LAB\labuser%Passw0rd!Lab123 -m SMB3 -c ls; get readme.txt /tmp/r.txt; quit
  getting file \readme.txt of size 16 as /tmp/r.txt (5.2 KiloBytes/sec) (average 5.2 KiloBytes/sec)
    .                                   D        0  Sat Dec  5 23:47:08 2026
    ..                                  D        0  Sat Dec  5 23:47:08 2026
    readme.txt                          N       16  Sat Dec  5 23:47:08 2026
  
  		3937374564 blocks of size 1024. 1850846312 blocks available
  (rc=0)
[gen] mode benign complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`forced-auth`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
