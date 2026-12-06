# dcsync.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:02Z; regenerate with: cyberlab doc <lab> dcsync.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:45:11Z |
| Frames | 125 (ether, pcap) |
| Duration | 3.658670 seconds (first packet 2026-12-05 23:45:03.390069 UTC) |
| Size | 28582 bytes |
| SHA-256 | `87298b3418504eef019185cc4bd92141c11601ec14ec5b62a934d35128ca871d` |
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
  n0 -- "66 frames" --> n1
  n1 -- "55 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `9a:4a:fa:fe:61:d8` | `generator` (built from `client-image/`) | 70 | 55 | Docker, while the lab ran |
| Server | `203.0.113.10` | `22:4c:1e:74:f2:40` | `victim` (built from `dc-image/`) | 55 | 66 | Docker, while the lab ran |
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

30 of 125 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.036 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.036 s ARP 203.0.113.10 is at 22:4c:1e:74:f2:40
  p0->>p1: [4] 0.036 s TCP 56422 → 445 [SYN]
  p0->>p1: [9] 0.039 s TCP 37602 → 389 [SYN]
  p0->>p2: [18] 1.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.260 s TCP 56424 → 445 [SYN]
  p0->>p1: [23] 3.260 s SMB Negotiate Protocol Request
  p1-->>p0: [25] 3.275 s SMB2 Negotiate Protocol Response
  p0->>p1: [27] 3.278 s SMB2 Negotiate Protocol Request
  p1-->>p0: [28] 3.280 s SMB2 Negotiate Protocol Response
  p0->>p1: [29] 3.282 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [30] 3.283 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [31] 3.287 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST…
  p1-->>p0: [32] 3.319 s SMB2 Session Setup Response
  p0->>p1: [33] 3.321 s SMB2 Tree Connect Request Tree: \\203.0.113.10\IPC$
  p1-->>p0: [34] 3.325 s SMB2 Tree Connect Response
  p0->>p1: [35] 3.326 s SMB2 Create Request File: samr
  p1-->>p0: [36] 3.329 s SMB2 Create Response File: samr
  p0->>p1: [37] 3.330 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [38] 3.330 s SMB2 Write Response
  p0->>p1: [39] 3.331 s SMB2 Read Request Len:1048576 Off:0 File: samr
  p1-->>p0: [40] 3.331 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [41] 3.332 s SAMR Connect request
  p1-->>p0: [42] 3.332 s SMB2 Write Response
  p0->>p1: [43] 3.333 s SMB2 Read Request Len:1048576 Off:0 File: samr
  p1-->>p0: [44] 3.334 s SMB2 Read Response, Error: STATUS_PENDING
  p1-->>p0: [45] 3.334 s SAMR Connect response
  p0->>p1: [47] 3.336 s SAMR LookupDomain request, LAB
  Note over p0,p1: 95 more frame(s) not drawn, 56 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 70, 20, 16]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 63
  "SMB2" : 22
  "DCERPC" : 15
  "DRSUAPI" : 9
  "SAMR" : 6
  "ARP" : 5
  "EPM" : 4
  "other" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:125 bytes:26558
  arp                                    frames:5 bytes:210
  ip                                     frames:120 bytes:26348
    tcp                                  frames:120 bytes:26348
      nbss                               frames:31 bytes:6366
        smb                              frames:1 bytes:139
        smb2                             frames:30 bytes:6227
          dcerpc                         frames:8 bytes:1806
            samr                         frames:6 bytes:1334
      dcerpc                             frames:26 bytes:15712
        epm                              frames:4 bytes:880
        drsuapi                          frames:9 bytes:2682
        dcerpc.encrypted_stub_data       frames:3 bytes:9942
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              54 17 kB          66 8769 bytes     120 26 kB         0.036011000         3.6227
```

Packets (first 40 of 125) (`tshark -n -r dcsync.pcap`):

```text
    1   0.000000 9a:4a:fa:fe:61:d8 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.035897 9a:4a:fa:fe:61:d8 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.035991 22:4c:1e:74:f2:40 → 9a:4a:fa:fe:61:d8 ARP 42 203.0.113.10 is at 22:4c:1e:74:f2:40
    4   0.036011 203.0.113.32 → 203.0.113.10 TCP 74 56422 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137352029 TSecr=0 WS=1024
    5   0.036046 203.0.113.10 → 203.0.113.32 TCP 74 445 → 56422 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559976054 TSecr=3137352029 WS=1024
    6   0.036072 203.0.113.32 → 203.0.113.10 TCP 66 56422 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137352029 TSecr=2559976054
    7   0.036129 203.0.113.32 → 203.0.113.10 TCP 66 56422 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137352029 TSecr=2559976054
    8   0.036473 203.0.113.10 → 203.0.113.32 TCP 66 445 → 56422 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559976055 TSecr=3137352029
    9   0.038885 203.0.113.32 → 203.0.113.10 TCP 74 37602 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137352032 TSecr=0 WS=1024
   10   0.038910 203.0.113.10 → 203.0.113.32 TCP 74 389 → 37602 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559976057 TSecr=3137352032 WS=1024
   11   0.038927 203.0.113.32 → 203.0.113.10 TCP 66 37602 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137352032 TSecr=2559976057
   12   0.038975 203.0.113.32 → 203.0.113.10 TCP 66 37602 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137352032 TSecr=2559976057
   13   0.039464 203.0.113.10 → 203.0.113.32 TCP 66 389 → 37602 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559976058 TSecr=3137352032
   14   0.042070 203.0.113.10 → 203.0.113.32 TCP 66 389 → 37602 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559976060 TSecr=3137352032
   15   0.042102 203.0.113.32 → 203.0.113.10 TCP 66 37602 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137352035 TSecr=2559976060
   16   0.046969 203.0.113.10 → 203.0.113.32 TCP 66 445 → 56422 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559976065 TSecr=3137352029
   17   0.047022 203.0.113.32 → 203.0.113.10 TCP 66 56422 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137352040 TSecr=2559976065
   18   1.001499 9a:4a:fa:fe:61:d8 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.001158 9a:4a:fa:fe:61:d8 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.260167 203.0.113.32 → 203.0.113.10 TCP 74 56424 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137355253 TSecr=0 WS=1024
   21   3.260211 203.0.113.10 → 203.0.113.32 TCP 74 445 → 56424 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559979278 TSecr=3137355253 WS=1024
   22   3.260228 203.0.113.32 → 203.0.113.10 TCP 66 56424 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137355253 TSecr=2559979278
   23   3.260486 203.0.113.32 → 203.0.113.10 SMB 139 Negotiate Protocol Request
   24   3.260491 203.0.113.10 → 203.0.113.32 TCP 66 445 → 56424 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=2559979279 TSecr=3137355254
   25   3.275100 203.0.113.10 → 203.0.113.32 SMB2 294 Negotiate Protocol Response
   26   3.275148 203.0.113.32 → 203.0.113.10 TCP 66 56424 → 445 [ACK] Seq=74 Ack=229 Win=64512 Len=0 TSval=3137355268 TSecr=2559979293
   27   3.277526 203.0.113.32 → 203.0.113.10 SMB2 176 Negotiate Protocol Request
   28   3.279999 203.0.113.10 → 203.0.113.32 SMB2 294 Negotiate Protocol Response
   29   3.281567 203.0.113.32 → 203.0.113.10 SMB2 224 Session Setup Request, NTLMSSP_NEGOTIATE
   30   3.283160 203.0.113.10 → 203.0.113.32 SMB2 315 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   31   3.287134 203.0.113.32 → 203.0.113.10 SMB2 466 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST\Administrator
   32   3.318882 203.0.113.10 → 203.0.113.32 SMB2 151 Session Setup Response
   33   3.320539 203.0.113.32 → 203.0.113.10 SMB2 180 Tree Connect Request Tree: \\203.0.113.10\IPC$
   34   3.324609 203.0.113.10 → 203.0.113.32 SMB2 150 Tree Connect Response
   35   3.325871 203.0.113.32 → 203.0.113.10 SMB2 198 Create Request File: samr
   36   3.329205 203.0.113.10 → 203.0.113.32 SMB2 222 Create Response File: samr
   37   3.329978 203.0.113.32 → 203.0.113.10 DCERPC 254 Bind: call_id: 1, Fragment: Single, 1 context items: SAMR V1.0 (32bit NDR)
   38   3.330059 203.0.113.10 → 203.0.113.32 SMB2 150 Write Response
   39   3.330945 203.0.113.32 → 203.0.113.10 SMB2 183 Read Request Len:1048576 Off:0 File: samr
   40   3.331012 203.0.113.10 → 203.0.113.32 DCERPC 218 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
… 85 more
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

impacket `secretsdump -just-dc-user krbtgt` binds DRSUAPI (e3514235-4b06-11d1-ab04-00c04fc2dcd2) over ncacn_ip_tcp and calls IDL_DRSGetNCChanges (opnum 3) to replicate krbtgt secrets. impacket 0.12.0 fails parsing Samba 4.19's DsCrackNames/DomainControllerInfo reply before reaching opnum 3, so a direct DsGetNCChanges call (same connection, sealed) emits opnum 3; the opnum sits in the cleartext PDU header even though the stub is sealed. Markers: DRSUAPI bind + opnum 3.

```mermaid
sequenceDiagram
  participant C as client
  participant DC as DC
  C->>DC: DCE/RPC bind DRSUAPI
  C->>DC: DRSBind
  C->>DC: DsGetNCChanges (opnum 3, sealed stub)
  DC-->>C: replication reply
```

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
  {"filter": "dcerpc", "min": 1, "endpoints": 2},
  {"filter": "dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2", "min": 1, "claim": "DRSUAPI (MS-DRSR) interface bind over ncacn_ip_tcp"},
  {"filter": "drsuapi.opnum == 3", "min": 1, "claim": "IDL_DRSGetNCChanges request (opnum 3): DCSync replication (ATT&CK T1003.006)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 125 frames (1..20000)
- PASS 'dcerpc' matches 34 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2' matches 2 frame(s), expected 1..∞ [claim: DRSUAPI (MS-DRSR) interface bind over ncacn_ip_tcp]
- PASS 'drsuapi.opnum == 3' matches 1 frame(s), expected 1..∞ [claim: IDL_DRSGetNCChanges request (opnum 3): DCSync replication (ATT&CK T1003.006)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dcsync"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dcsync.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/dcsync.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> dcsync`
- **Environment:** `MODE=dcsync`, `PCAP=dcsync`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dcsync.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim dcsync` |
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

Generator output (last 15 lines of [`dcsync.generator.log`](dcsync.generator.log)):

```text
  
  [*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
  [*] Using the DRSUAPI method to get NTDS.DIT secrets
  [-] byte indices must be integers or slices, not str
  [*] Something went wrong with the DRSUAPI approach. Try again with -use-vss parameter
  [*] Cleaning up... 
  (rc=0)
-- direct IDL_DRSGetNCChanges (opnum 3), sealed, so the replication request itself is on the wire:
+ /opt/venv/bin/python3 /lab/drsuapi_getncchanges.py 203.0.113.10 LAB.TEST Administrator Passw0rd!Lab123 privacy
  [drs] endpoint ncacn_ip_tcp:203.0.113.10[49153] auth privacy
  [drs] DRSUAPI bind OK
  [drs] DRSBind OK, handle acquired
  [drs] DsGetNCChanges (opnum 3) replied
  (rc=0)
[gen] mode dcsync complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dcsync` with the copy as `<lab-dir>`. It regenerates `out/dcsync.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
