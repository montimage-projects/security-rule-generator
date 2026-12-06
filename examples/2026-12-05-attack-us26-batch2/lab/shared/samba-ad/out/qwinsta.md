# qwinsta.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:02Z; regenerate with: cyberlab doc <lab> qwinsta.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:46:07Z |
| Frames | 40 (ether, pcap) |
| Duration | 3.446867 seconds (first packet 2026-12-05 23:45:59.491804 UTC) |
| Size | 5192 bytes |
| SHA-256 | `5e80d2ec63a0dbdb002ba72ee951dc6e6b949bee6fe5f8b019fd89a5a845cf78` |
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
  n0 -- "19 frames" --> n1
  n1 -- "17 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `5e:74:22:ba:52:ae` | `generator` (built from `client-image/`) | 23 | 17 | Docker, while the lab ran |
| Server | `203.0.113.10` | `72:6b:30:8e:bc:50` | `victim` (built from `dc-image/`) | 17 | 19 | Docker, while the lab ran |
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

20 of 40 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.036 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.037 s ARP 203.0.113.10 is at 72:6b:30:8e:bc:50
  p0->>p1: [4] 0.037 s TCP 52856 → 445 [SYN]
  p0->>p1: [9] 0.039 s TCP 60168 → 389 [SYN]
  p0->>p2: [18] 1.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.002 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.234 s TCP 41526 → 445 [SYN]
  p0->>p1: [23] 3.234 s SMB Negotiate Protocol Request
  p1-->>p0: [25] 3.253 s SMB2 Negotiate Protocol Response
  p0->>p1: [27] 3.257 s SMB2 Negotiate Protocol Request
  p1-->>p0: [28] 3.259 s SMB2 Negotiate Protocol Response
  p0->>p1: [29] 3.260 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [30] 3.262 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [31] 3.264 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST…
  p1-->>p0: [32] 3.294 s SMB2 Session Setup Response
  p0->>p1: [33] 3.295 s SMB2 Tree Connect Request Tree: \\203.0.113.10\IPC$
  p1-->>p0: [34] 3.298 s SMB2 Tree Connect Response
  p0->>p1: [35] 3.299 s SMB2 Create Request File: LSM_API_service
  p1-->>p0: [37] 3.415 s SMB2 Create Response, Error: STATUS_OBJECT_NAME_NOT_FOUND
  Note over p0,p1: 20 more frame(s) not drawn, 20 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 17, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 23
  "SMB2" : 11
  "ARP" : 5
  "SMB" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:40 bytes:4528
  arp                                    frames:5 bytes:210
  ip                                     frames:35 bytes:4318
    tcp                                  frames:35 bytes:4318
      nbss                               frames:12 bytes:2752
        smb                              frames:1 bytes:139
        smb2                             frames:11 bytes:2613
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              16 2031 bytes      19 2287 bytes      35 4318 bytes     0.036574000         3.4103
```

Packets (`tshark -n -r qwinsta.pcap`):

```text
    1   0.000000 5e:74:22:ba:52:ae → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.036487 5e:74:22:ba:52:ae → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.036559 72:6b:30:8e:bc:50 → 5e:74:22:ba:52:ae ARP 42 203.0.113.10 is at 72:6b:30:8e:bc:50
    4   0.036574 203.0.113.32 → 203.0.113.10 TCP 74 52856 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137408131 TSecr=0 WS=1024
    5   0.036612 203.0.113.10 → 203.0.113.32 TCP 74 445 → 52856 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560032156 TSecr=3137408131 WS=1024
    6   0.036640 203.0.113.32 → 203.0.113.10 TCP 66 52856 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137408131 TSecr=2560032156
    7   0.036662 203.0.113.32 → 203.0.113.10 TCP 66 52856 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137408131 TSecr=2560032156
    8   0.036730 203.0.113.10 → 203.0.113.32 TCP 66 445 → 52856 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560032157 TSecr=3137408131
    9   0.039452 203.0.113.32 → 203.0.113.10 TCP 74 60168 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137408134 TSecr=0 WS=1024
   10   0.039470 203.0.113.10 → 203.0.113.32 TCP 74 389 → 60168 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560032159 TSecr=3137408134 WS=1024
   11   0.039484 203.0.113.32 → 203.0.113.10 TCP 66 60168 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137408134 TSecr=2560032159
   12   0.039526 203.0.113.32 → 203.0.113.10 TCP 66 60168 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137408134 TSecr=2560032159
   13   0.039728 203.0.113.10 → 203.0.113.32 TCP 66 389 → 60168 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560032160 TSecr=3137408134
   14   0.042657 203.0.113.10 → 203.0.113.32 TCP 66 389 → 60168 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560032162 TSecr=3137408134
   15   0.042689 203.0.113.32 → 203.0.113.10 TCP 66 60168 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137408137 TSecr=2560032162
   16   0.044801 203.0.113.10 → 203.0.113.32 TCP 66 445 → 52856 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560032165 TSecr=3137408131
   17   0.044828 203.0.113.32 → 203.0.113.10 TCP 66 52856 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137408140 TSecr=2560032165
   18   1.000759 5e:74:22:ba:52:ae → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.001575 5e:74:22:ba:52:ae → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.233822 203.0.113.32 → 203.0.113.10 TCP 74 41526 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137411329 TSecr=0 WS=1024
   21   3.233895 203.0.113.10 → 203.0.113.32 TCP 74 445 → 41526 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560035354 TSecr=3137411329 WS=1024
   22   3.233928 203.0.113.32 → 203.0.113.10 TCP 66 41526 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137411329 TSecr=2560035354
   23   3.234202 203.0.113.32 → 203.0.113.10 SMB 139 Negotiate Protocol Request
   24   3.234207 203.0.113.10 → 203.0.113.32 TCP 66 445 → 41526 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=2560035354 TSecr=3137411329
   25   3.252925 203.0.113.10 → 203.0.113.32 SMB2 294 Negotiate Protocol Response
   26   3.253043 203.0.113.32 → 203.0.113.10 TCP 66 41526 → 445 [ACK] Seq=74 Ack=229 Win=64512 Len=0 TSval=3137411348 TSecr=2560035373
   27   3.256826 203.0.113.32 → 203.0.113.10 SMB2 176 Negotiate Protocol Request
   28   3.259007 203.0.113.10 → 203.0.113.32 SMB2 294 Negotiate Protocol Response
   29   3.260073 203.0.113.32 → 203.0.113.10 SMB2 224 Session Setup Request, NTLMSSP_NEGOTIATE
   30   3.261531 203.0.113.10 → 203.0.113.32 SMB2 315 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   31   3.263902 203.0.113.32 → 203.0.113.10 SMB2 466 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST\Administrator
   32   3.293518 203.0.113.10 → 203.0.113.32 SMB2 151 Session Setup Response
   33   3.294595 203.0.113.32 → 203.0.113.10 SMB2 180 Tree Connect Request Tree: \\203.0.113.10\IPC$
   34   3.297904 203.0.113.10 → 203.0.113.32 SMB2 150 Tree Connect Response
   35   3.299009 203.0.113.32 → 203.0.113.10 SMB2 220 Create Request File: LSM_API_service
   36   3.339758 203.0.113.10 → 203.0.113.32 TCP 66 445 → 41526 [ACK] Seq=875 Ack=1010 Win=65536 Len=0 TSval=2560035460 TSecr=3137411394
   37   3.415174 203.0.113.10 → 203.0.113.32 SMB2 143 Create Response, Error: STATUS_OBJECT_NAME_NOT_FOUND
   38   3.446642 203.0.113.32 → 203.0.113.10 TCP 66 41526 → 445 [FIN, ACK] Seq=1010 Ack=952 Win=64512 Len=0 TSval=3137411541 TSecr=2560035535
   39   3.446819 203.0.113.10 → 203.0.113.32 TCP 66 445 → 41526 [FIN, ACK] Seq=952 Ack=1011 Win=65536 Len=0 TSval=2560035567 TSecr=3137411541
   40   3.446867 203.0.113.32 → 203.0.113.10 TCP 66 41526 → 445 [ACK] Seq=1011 Ack=953 Win=64512 Len=0 TSval=3137411542 TSecr=2560035567
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

impacket `tstool qwinsta` opens the Terminal-Services Local Session Manager named pipe (LSM_API_service) over SMB2 to enumerate sessions. Samba lacks TermSrv and returns STATUS_OBJECT_NAME_NOT_FOUND; the SMB2 CREATE naming LSM_API_service is the session-enumeration marker.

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
  {"filter": "smb2", "min": 1, "endpoints": 2},
  {"filter": "smb2.filename == \"LSM_API_service\"", "min": 1, "claim": "Local Session Manager (TSTS) pipe open: remote session enumeration (ATT&CK T1033)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 40 frames (1..20000)
- PASS 'smb2' matches 11 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'smb2.filename == "LSM_API_service"' matches 1 frame(s), expected 1..∞ [claim: Local Session Manager (TSTS) pipe open: remote session enumeration (ATT&CK T1033)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode qwinsta"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/qwinsta.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/qwinsta.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> qwinsta`
- **Environment:** `MODE=qwinsta`, `PCAP=qwinsta`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/qwinsta.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim qwinsta` |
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

Generator output (last 15 lines of [`qwinsta.generator.log`](qwinsta.generator.log)):

```text
      self._dce.connect()
    File "/opt/venv/lib/python3.11/site-packages/impacket/dcerpc/v5/rpcrt.py", line 805, in connect
      return self._transport.connect()
             ^^^^^^^^^^^^^^^^^^^^^^^^^
    File "/opt/venv/lib/python3.11/site-packages/impacket/dcerpc/v5/transport.py", line 520, in connect
      self.__handle = self.__smb_connection.openFile(self.__tid, self.__filename)
                      ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
    File "/opt/venv/lib/python3.11/site-packages/impacket/smbconnection.py", line 528, in openFile
      raise SessionError(e.get_error_code(), e.get_error_packet())
  impacket.smbconnection.SessionError: SMB SessionError: code: 0xc0000034 - STATUS_OBJECT_NAME_NOT_FOUND - The object name is not found.
  Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies 
  
  [-] SMB SessionError: code: 0xc0000034 - STATUS_OBJECT_NAME_NOT_FOUND - The object name is not found.
  (rc=0)
[gen] mode qwinsta complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> qwinsta` with the copy as `<lab-dir>`. It regenerates `out/qwinsta.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
