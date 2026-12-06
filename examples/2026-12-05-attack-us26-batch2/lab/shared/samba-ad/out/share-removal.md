# share-removal.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:02Z; regenerate with: cyberlab doc <lab> share-removal.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:46:44Z |
| Frames | 95 (ether, pcap) |
| Duration | 3.190025 seconds (first packet 2026-12-05 23:46:35.992084 UTC) |
| Size | 16548 bytes |
| SHA-256 | `bc36bf0e3be9674ae58e1664182b14d11107667ca5c23e5fb39c43b06450badf` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.32`** (lab service `generator`, built from `client-image/`) talks to **Server `203.0.113.10`** (lab service `victim`, built from `dc-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.32<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>203.0.113.10<br/>service victim<br/>built from dc-image/"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "48 frames" --> n1
  n1 -- "43 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `22:4b:98:0d:92:52` | `generator` (built from `client-image/`) | 52 | 43 | Docker, while the lab ran |
| Server | `203.0.113.10` | `72:67:c2:f5:73:ba` | `victim` (built from `dc-image/`) | 43 | 48 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 4 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.10` (`victim`), `203.0.113.32` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | OS Credential Dumping: DCSync |
| ATT&CK technique | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | System Services: Service Execution |
| ATT&CK technique | [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery |
| ATT&CK technique | [T1482](https://attack.mitre.org/techniques/T1482/) | Domain Trust Discovery |
| ATT&CK technique | [T1187](https://attack.mitre.org/techniques/T1187/) | Forced Authentication (forced-auth is a separate lab). CVE none (generic techniques) |
| Other | — | CWE/CAPEC not checked (calling-agent request derives from the rules' own ATT&CK ids). |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** impacket 0.12.0 client tools (secretsdump, services, tstool, GetADUsers, smbclient) and ldapsearch/kinit issue the real client requests documented at attack.mitre.org and in impacket's dcerpc/v5 modules (drsuapi.py, scmr.py, tsch/tsts); Samba AD DC answers or refuses, and the client request on the wire is the detection marker. Departures: synthetic throwaway realm LAB.TEST and credentials; no exploit/shellcode (EternalBlue out of scope); DCSync dumps only krbtgt metadata, not a working credential theft of value.

## What it contains

- **Protocol:** DCE/RPC over ncacn_ip_tcp (epmapper TCP 135 + dynamic port) and over SMB2 named pipes (TCP 445); LDAP (TCP 389); Kerberos (TCP 88); SMB2 (TCP 445). Cleartext (no TLS; SMB signing on, SMB encryption disabled server-side so the RPC/pipe markers stay visible).
- **Made for:** calling agent (issue #91 Linux-only evidence refresh); the traces re-test the batch-2 Windows-protocol rules that were previously tested only on crafted Scapy traces.
- **Mission scope:** Windows AD protocol markers (DRSUAPI DCSync, SVCCTL remote service create, TSTS session enumeration, LDAP trust discovery, SMB tree disconnect) against a real Samba Active Directory Domain Controller, for the security-rule-generator #91 batch-2 detection rules (MMT 360/361/367/368/369, Snort 1091301/1091305/1091310/1091335/1091340, Suricata 1092360/1092370/1092350/1092380-81/1092390).
- **Tool version:** impacket = 0.12.0 (pip impacket==0.12.0, released 2024-05, inside the US26 2024-01..2026-05 collection window); Samba = 4.19.5 (Ubuntu 24.04 samba package).
- **Era:** 2024-05..2026-05
- **Requested:** 2026-12-06: issue #91 Linux-only evidence refresh — created lab; added dcsync, dcsync-nopriv, psexec, qwinsta, trust-discovery, share-removal, benign.

### Exchange

30 of 95 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.029 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.029 s ARP 203.0.113.10 is at 72:67:c2:f5:73:ba
  p0->>p1: [4] 0.029 s TCP 46480 → 445 [SYN]
  p0->>p1: [9] 0.031 s TCP 48894 → 389 [SYN]
  p0->>p2: [18] 1.002 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.069 s TCP 46488 → 445 [SYN]
  p0->>p1: [23] 3.069 s SMB2 Negotiate Protocol Request
  p1-->>p0: [25] 3.090 s SMB2 Negotiate Protocol Response
  p0->>p1: [27] 3.091 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [28] 3.094 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [29] 3.094 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST…
  p1-->>p0: [30] 3.124 s SMB2 Session Setup Response
  p0->>p1: [31] 3.124 s SMB2 Tree Connect Request Tree: \\203.0.113.10\IPC$
  p1-->>p0: [32] 3.128 s SMB2 Tree Connect Response
  p0->>p1: [33] 3.128 s SMB2 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \203.0…
  p1-->>p0: [34] 3.128 s SMB2 Ioctl Response, Error: STATUS_NOT_FOUND
  p0->>p1: [35] 3.129 s SMB2 Tree Disconnect Request
  p1-->>p0: [36] 3.129 s SMB2 Tree Disconnect Response
  p0->>p1: [37] 3.129 s SMB2 Tree Connect Request Tree: \\203.0.113.10\netlogon
  p1-->>p0: [38] 3.130 s SMB2 Tree Connect Response
  p0->>p1: [39] 3.130 s SMB2 Create Request File:
  p1-->>p0: [40] 3.131 s SMB2 Create Response File:
  p0->>p1: [41] 3.131 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [42] 3.131 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [43] 3.131 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [44] 3.131 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [45] 3.131 s SMB2 Close Request File:
  p1-->>p0: [46] 3.131 s SMB2 Close Response
  Note over p0,p1: 65 more frame(s) not drawn, 26 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 76]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 60
  "TCP" : 30
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:95 bytes:15004
  arp                                    frames:5 bytes:210
  ip                                     frames:90 bytes:14794
    tcp                                  frames:90 bytes:14794
      nbss                               frames:60 bytes:12750
        smb2                             frames:60 bytes:12750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              42 7072 bytes      48 7722 bytes      90 14 kB         0.028740000         3.1613
```

Packets (first 40 of 95) (`tshark -n -r share-removal.pcap`):

```text
    1   0.000000 22:4b:98:0d:92:52 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.028706 22:4b:98:0d:92:52 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.028735 72:67:c2:f5:73:ba → 22:4b:98:0d:92:52 ARP 42 203.0.113.10 is at 72:67:c2:f5:73:ba
    4   0.028740 203.0.113.32 → 203.0.113.10 TCP 74 46480 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137444624 TSecr=0 WS=1024
    5   0.028755 203.0.113.10 → 203.0.113.32 TCP 74 445 → 46480 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560068649 TSecr=3137444624 WS=1024
    6   0.028769 203.0.113.32 → 203.0.113.10 TCP 66 46480 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137444624 TSecr=2560068649
    7   0.028788 203.0.113.32 → 203.0.113.10 TCP 66 46480 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137444624 TSecr=2560068649
    8   0.030458 203.0.113.10 → 203.0.113.32 TCP 66 445 → 46480 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560068651 TSecr=3137444624
    9   0.031359 203.0.113.32 → 203.0.113.10 TCP 74 48894 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137444626 TSecr=0 WS=1024
   10   0.031387 203.0.113.10 → 203.0.113.32 TCP 74 389 → 48894 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560068651 TSecr=3137444626 WS=1024
   11   0.031406 203.0.113.32 → 203.0.113.10 TCP 66 48894 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137444626 TSecr=2560068651
   12   0.031480 203.0.113.32 → 203.0.113.10 TCP 66 48894 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137444627 TSecr=2560068651
   13   0.032458 203.0.113.10 → 203.0.113.32 TCP 66 389 → 48894 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560068653 TSecr=3137444627
   14   0.035106 203.0.113.10 → 203.0.113.32 TCP 66 389 → 48894 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560068655 TSecr=3137444627
   15   0.035139 203.0.113.32 → 203.0.113.10 TCP 66 48894 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137444630 TSecr=2560068655
   16   0.039058 203.0.113.10 → 203.0.113.32 TCP 66 445 → 46480 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560068659 TSecr=3137444624
   17   0.039098 203.0.113.32 → 203.0.113.10 TCP 66 46480 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137444634 TSecr=2560068659
   18   1.001572 22:4b:98:0d:92:52 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.000744 22:4b:98:0d:92:52 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.068657 203.0.113.32 → 203.0.113.10 TCP 74 46488 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137447664 TSecr=0 WS=1024
   21   3.068703 203.0.113.10 → 203.0.113.32 TCP 74 445 → 46488 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560071689 TSecr=3137447664 WS=1024
   22   3.068721 203.0.113.32 → 203.0.113.10 TCP 66 46488 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137447664 TSecr=2560071689
   23   3.068834 203.0.113.32 → 203.0.113.10 SMB2 302 Negotiate Protocol Request
   24   3.068837 203.0.113.10 → 203.0.113.32 TCP 66 445 → 46488 [ACK] Seq=1 Ack=237 Win=65536 Len=0 TSval=2560071689 TSecr=3137447664
   25   3.089886 203.0.113.10 → 203.0.113.32 SMB2 354 Negotiate Protocol Response
   26   3.090071 203.0.113.32 → 203.0.113.10 TCP 66 46488 → 445 [ACK] Seq=237 Ack=289 Win=64512 Len=0 TSval=3137447685 TSecr=2560071710
   27   3.090977 203.0.113.32 → 203.0.113.10 SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
   28   3.093608 203.0.113.10 → 203.0.113.32 SMB2 315 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   29   3.093734 203.0.113.32 → 203.0.113.10 SMB2 630 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST\Administrator
   30   3.123619 203.0.113.10 → 203.0.113.32 SMB2 171 Session Setup Response
   31   3.124048 203.0.113.32 → 203.0.113.10 SMB2 180 Tree Connect Request Tree: \\203.0.113.10\IPC$
   32   3.127826 203.0.113.10 → 203.0.113.32 SMB2 150 Tree Connect Response
   33   3.128150 203.0.113.32 → 203.0.113.10 SMB2 238 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \203.0.113.10\netlogon
   34   3.128399 203.0.113.10 → 203.0.113.32 SMB2 143 Ioctl Response, Error: STATUS_NOT_FOUND
   35   3.128574 203.0.113.32 → 203.0.113.10 SMB2 138 Tree Disconnect Request
   36   3.128631 203.0.113.10 → 203.0.113.32 SMB2 138 Tree Disconnect Response
   37   3.128800 203.0.113.32 → 203.0.113.10 SMB2 188 Tree Connect Request Tree: \\203.0.113.10\netlogon
   38   3.129748 203.0.113.10 → 203.0.113.32 SMB2 150 Tree Connect Response
   39   3.130076 203.0.113.32 → 203.0.113.10 SMB2 191 Create Request File: 
   40   3.130560 203.0.113.10 → 203.0.113.32 SMB2 222 Create Response File:
… 55 more
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

smbclient connects to \\DC\netlogon and \\DC\sysvol (SMB2 TREE_CONNECT, cmd 3) and disconnects (SMB2 TREE_DISCONNECT, cmd 4) — the net-use/delete equivalent.

### References

- ATT&CK T1003.006 Credential Dumping: DCSync — https://attack.mitre.org/techniques/T1003/006/
- ATT&CK T1569.002 System Services: Service Execution — https://attack.mitre.org/techniques/T1569/002/
- ATT&CK T1033 System Owner/User Discovery — https://attack.mitre.org/techniques/T1033/
- ATT&CK T1482 Domain Trust Discovery — https://attack.mitre.org/techniques/T1482/
- impacket (MS-DRSR DRSGetNCChanges, MS-SCMR, TSTS) — https://github.com/fortra/impacket
- MS-DRSR / DCE-RPC PDU header (opnum offset) — https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smb2.cmd == 3", "min": 1, "claim": "SMB2 TREE_CONNECT to a share"},
  {"filter": "smb2.cmd == 4", "min": 1, "claim": "SMB2 TREE_DISCONNECT (net use /delete equivalent)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 95 frames (1..20000)
- PASS 'smb2.cmd == 3' matches 8 frame(s), expected 1..∞ [claim: SMB2 TREE_CONNECT to a share]
- PASS 'smb2.cmd == 4' matches 8 frame(s), expected 1..∞ [claim: SMB2 TREE_DISCONNECT (net use /delete equivalent)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode share-removal"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/share-removal.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/share-removal.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> share-removal`
- **Environment:** `MODE=share-removal`, `PCAP=share-removal`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/share-removal.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim share-removal` |
| victim | built from `dc-image/Dockerfile` | the image's default command |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| generator | `client-image/Dockerfile` | — | `—` | — | https://github.com/fortra/impacket |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-samba-ad-victim:latest` | `sha256:7a23b4f1d988` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-samba-ad-generator:latest` | `sha256:e6c7234750eb` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | `sha256:10e4e5c703ae` | `ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | linux/arm64/v8 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `2cacda6b26eb82f4…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `c104cb6df653b6df…` | same |
| [`client-image/drsuapi_getncchanges.py`](../client-image/drsuapi_getncchanges.py) | `a2ac4dda5f95bc67…` | same |
| [`client-image/drsuapi_nopriv.py`](../client-image/drsuapi_nopriv.py) | `9dc556b661208f7e…` | same |
| [`client-image/krb5.conf`](../client-image/krb5.conf) | `54e417f482fe253a…` | same |
| [`client-image/run.sh`](../client-image/run.sh) | `024559536f2f217c…` | same |
| [`dc-image/Dockerfile`](../dc-image/Dockerfile) | `4e3eaec6679319e1…` | same |
| [`dc-image/entrypoint.sh`](../dc-image/entrypoint.sh) | `090a98aee3637f29…` | same |

Generator output (last 15 lines of [`share-removal.generator.log`](share-removal.generator.log)):

```text
### SMB tree connect to a share then disconnect (net use /delete equivalent)
+ smbclient //203.0.113.10/netlogon -U LAB.TEST\Administrator%Passw0rd!Lab123 -c ls; quit
    .                                   D        0  Sat Dec  5 23:46:30 2026
    ..                                  D        0  Sat Dec  5 23:46:30 2026
  
  		3937374564 blocks of size 1024. 1851204184 blocks available
  (rc=0)
+ smbclient //203.0.113.10/sysvol -U LAB.TEST\Administrator%Passw0rd!Lab123 -c ls; quit
    .                                   D        0  Sat Dec  5 23:46:32 2026
    ..                                  D        0  Sat Dec  5 23:46:32 2026
    lab.test                            D        0  Sat Dec  5 23:46:31 2026
  
  		3937374564 blocks of size 1024. 1851204168 blocks available
  (rc=0)
[gen] mode share-removal complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> share-removal` with the copy as `<lab-dir>`. It regenerates `out/share-removal.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
