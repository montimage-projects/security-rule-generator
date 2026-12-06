# dcsync-nopriv.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:02Z; regenerate with: cyberlab doc <lab> dcsync-nopriv.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:45:30Z |
| Frames | 46 (ether, pcap) |
| Duration | 3.182508 seconds (first packet 2026-12-05 23:45:21.991390 UTC) |
| Size | 4986 bytes |
| SHA-256 | `ebf970e05ab680208c37bf004895bf2604e042434c6bcef6ef30f49ea4a42170` |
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
  n0 -- "23 frames" --> n1
  n1 -- "19 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `22:aa:5e:fd:37:21` | `generator` (built from `client-image/`) | 27 | 19 | Docker, while the lab ran |
| Server | `203.0.113.10` | `aa:c6:67:21:4f:ca` | `victim` (built from `dc-image/`) | 19 | 23 | Docker, while the lab ran |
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

18 of 46 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.034 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.034 s ARP 203.0.113.10 is at aa:c6:67:21:4f:ca
  p0->>p1: [4] 0.034 s TCP 58132 → 445 [SYN]
  p0->>p1: [9] 0.037 s TCP 49886 → 389 [SYN]
  p0->>p2: [18] 1.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.127 s TCP 46200 → 135 [SYN]
  p0->>p1: [23] 3.127 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [25] 3.128 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [27] 3.129 s EPM Map request, DRSUAPI, 32bit NDR
  p1-->>p0: [28] 3.131 s EPM Map response, DRSUAPI, 32bit NDR
  p0->>p1: [32] 3.132 s TCP 47200 → 49153 [SYN]
  p0->>p1: [35] 3.133 s DCERPC Bind: call_id: 1, Fragment: Single, 1 context ite…
  p1-->>p0: [37] 3.136 s DCERPC Bind_ack: call_id: 1, Fragment: Single, max_xmit:…
  p0->>p1: [39] 3.139 s DCERPC AUTH3: call_id: 1, Fragment: Single, NTLMSSP_AUTH…
  p0->>p1: [41] 3.181 s DRSUAPI DsBind request
  p1-->>p0: [43] 3.181 s DCERPC Fault: call_id: 2, Fragment: Single, Ctx: 0, stat…
  Note over p0,p1: 28 more frame(s) not drawn, 28 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 27]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 32
  "DCERPC" : 6
  "ARP" : 5
  "EPM" : 2
  "DRSUAPI" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:46 bytes:4226
  arp                                    frames:5 bytes:210
  ip                                     frames:41 bytes:4016
    tcp                                  frames:41 bytes:4016
      dcerpc                             frames:9 bytes:1840
        epm                              frames:2 bytes:440
        drsuapi                          frames:1 bytes:198
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              18 1674 bytes      23 2342 bytes      41 4016 bytes     0.033868000         3.1486
```

Packets (first 40 of 46) (`tshark -n -r dcsync-nopriv.pcap`):

```text
    1   0.000000 22:aa:5e:fd:37:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.033762 22:aa:5e:fd:37:21 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.033850 aa:c6:67:21:4f:ca → 22:aa:5e:fd:37:21 ARP 42 203.0.113.10 is at aa:c6:67:21:4f:ca
    4   0.033868 203.0.113.32 → 203.0.113.10 TCP 74 58132 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137370628 TSecr=0 WS=1024
    5   0.033899 203.0.113.10 → 203.0.113.32 TCP 74 445 → 58132 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559994653 TSecr=3137370628 WS=1024
    6   0.033926 203.0.113.32 → 203.0.113.10 TCP 66 58132 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137370628 TSecr=2559994653
    7   0.033982 203.0.113.32 → 203.0.113.10 TCP 66 58132 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137370628 TSecr=2559994653
    8   0.034156 203.0.113.10 → 203.0.113.32 TCP 66 445 → 58132 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559994654 TSecr=3137370628
    9   0.037244 203.0.113.32 → 203.0.113.10 TCP 74 49886 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137370632 TSecr=0 WS=1024
   10   0.037288 203.0.113.10 → 203.0.113.32 TCP 74 389 → 49886 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559994657 TSecr=3137370632 WS=1024
   11   0.037317 203.0.113.32 → 203.0.113.10 TCP 66 49886 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137370632 TSecr=2559994657
   12   0.037369 203.0.113.32 → 203.0.113.10 TCP 66 49886 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137370632 TSecr=2559994657
   13   0.038172 203.0.113.10 → 203.0.113.32 TCP 66 389 → 49886 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559994658 TSecr=3137370632
   14   0.041494 203.0.113.10 → 203.0.113.32 TCP 66 389 → 49886 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559994661 TSecr=3137370632
   15   0.041526 203.0.113.32 → 203.0.113.10 TCP 66 49886 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137370636 TSecr=2559994661
   16   0.043717 203.0.113.10 → 203.0.113.32 TCP 66 445 → 58132 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2559994663 TSecr=3137370628
   17   0.043760 203.0.113.32 → 203.0.113.10 TCP 66 58132 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137370638 TSecr=2559994663
   18   1.000665 22:aa:5e:fd:37:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.000896 22:aa:5e:fd:37:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.126801 203.0.113.32 → 203.0.113.10 TCP 74 46200 → 135 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137373721 TSecr=0 WS=1024
   21   3.126824 203.0.113.10 → 203.0.113.32 TCP 74 135 → 46200 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559997746 TSecr=3137373721 WS=1024
   22   3.126844 203.0.113.32 → 203.0.113.10 TCP 66 46200 → 135 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137373721 TSecr=2559997746
   23   3.127042 203.0.113.32 → 203.0.113.10 DCERPC 138 Bind: call_id: 1, Fragment: Single, 1 context items: EPMv4 V3.0 (32bit NDR)
   24   3.127047 203.0.113.10 → 203.0.113.32 TCP 66 135 → 46200 [ACK] Seq=1 Ack=73 Win=65536 Len=0 TSval=2559997746 TSecr=3137373721
   25   3.128489 203.0.113.10 → 203.0.113.32 DCERPC 126 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance
   26   3.128518 203.0.113.32 → 203.0.113.10 TCP 66 46200 → 135 [ACK] Seq=73 Ack=61 Win=64512 Len=0 TSval=3137373723 TSecr=2559997748
   27   3.129380 203.0.113.32 → 203.0.113.10 EPM 222 Map request, DRSUAPI, 32bit NDR
   28   3.131395 203.0.113.10 → 203.0.113.32 EPM 218 Map response, DRSUAPI, 32bit NDR
   29   3.131983 203.0.113.32 → 203.0.113.10 TCP 66 46200 → 135 [FIN, ACK] Seq=229 Ack=213 Win=64512 Len=0 TSval=3137373726 TSecr=2559997751
   30   3.132030 203.0.113.10 → 203.0.113.32 TCP 66 135 → 46200 [FIN, ACK] Seq=213 Ack=230 Win=65536 Len=0 TSval=2559997751 TSecr=3137373726
   31   3.132041 203.0.113.32 → 203.0.113.10 TCP 66 46200 → 135 [ACK] Seq=230 Ack=214 Win=64512 Len=0 TSval=3137373726 TSecr=2559997751
   32   3.132070 203.0.113.32 → 203.0.113.10 TCP 74 47200 → 49153 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137373726 TSecr=0 WS=1024
   33   3.132081 203.0.113.10 → 203.0.113.32 TCP 74 49153 → 47200 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2559997751 TSecr=3137373726 WS=1024
   34   3.132089 203.0.113.32 → 203.0.113.10 TCP 66 47200 → 49153 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137373726 TSecr=2559997751
   35   3.132584 203.0.113.32 → 203.0.113.10 DCERPC 178 Bind: call_id: 1, Fragment: Single, 1 context items: DRSUAPI V4.0 (32bit NDR), NTLMSSP_NEGOTIATE
   36   3.132589 203.0.113.10 → 203.0.113.32 TCP 66 49153 → 47200 [ACK] Seq=1 Ack=113 Win=65536 Len=0 TSval=2559997752 TSecr=3137373727
   37   3.136267 203.0.113.10 → 203.0.113.32 DCERPC 276 Bind_ack: call_id: 1, Fragment: Single, max_xmit: 4280 max_recv: 4280, 1 results: Acceptance, NTLMSSP_CHALLENGE
   38   3.136287 203.0.113.32 → 203.0.113.10 TCP 66 47200 → 49153 [ACK] Seq=113 Ack=211 Win=64512 Len=0 TSval=3137373731 TSecr=2559997756
   39   3.139262 203.0.113.32 → 203.0.113.10 DCERPC 386 AUTH3: call_id: 1, Fragment: Single, NTLMSSP_AUTH, User: LAB.TEST\Administrator
   40   3.181157 203.0.113.10 → 203.0.113.32 TCP 66 49153 → 47200 [ACK] Seq=211 Ack=433 Win=65536 Len=0 TSval=2559997801 TSecr=3137373734
… 6 more
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

Same DRSUAPI bind but RPC auth level PKT_INTEGRITY (sign only, not sealed), so that the opnum-3 stub would be in cleartext. **Samba AD DC requires RPC packet privacy for DRSUAPI replication**: it refuses the GetNCChanges at integrity level, so the DsGetNCChanges request is not transmitted. The integrity-level DRSUAPI bind is captured; the unsealed opnum-3 stub cannot be produced against Samba (it would require a server that accepts unsealed replication, e.g. a misconfigured DC). Recorded, not worked around.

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
  {"filter": "dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2", "min": 1, "claim": "DRSUAPI bind at RPC auth level PKT_INTEGRITY (sign only, no seal)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 46 frames (1..20000)
- PASS 'dcerpc' matches 9 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'dcerpc.cn_bind_to_uuid == e3514235-4b06-11d1-ab04-00c04fc2dcd2' matches 1 frame(s), expected 1..∞ [claim: DRSUAPI bind at RPC auth level PKT_INTEGRITY (sign only, no seal)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dcsync-nopriv"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dcsync-nopriv.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/dcsync-nopriv.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> dcsync-nopriv`
- **Environment:** `MODE=dcsync-nopriv`, `PCAP=dcsync-nopriv`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dcsync-nopriv.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim dcsync-nopriv` |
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

Generator output (last 9 lines of [`dcsync-nopriv.generator.log`](dcsync-nopriv.generator.log)):

```text
[gen] waiting for DC 203.0.113.10 (LDAP 389 + SMB 445)
[gen] DC reachable after 1s
### DCSync variant: DRSUAPI bind + DsGetNCChanges with PKT_INTEGRITY (sign only, no seal), opnum 3 stub cleartext
+ /opt/venv/bin/python3 /lab/drsuapi_getncchanges.py 203.0.113.10 LAB.TEST Administrator Passw0rd!Lab123 integrity
  [drs] endpoint ncacn_ip_tcp:203.0.113.10[49153] auth integrity
  [drs] DRSUAPI bind OK
  [drs] error: DCERPCException()
  (rc=0)
[gen] mode dcsync-nopriv complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dcsync-nopriv` with the copy as `<lab-dir>`. It regenerates `out/dcsync-nopriv.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
