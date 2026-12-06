# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:08Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:47:02Z |
| Frames | 159 (ether, pcap) |
| Duration | 3.340709 seconds (first packet 2026-12-05 23:46:54.176519 UTC) |
| Size | 28058 bytes |
| SHA-256 | `f381a0104c0640a03aef3d9010bca4c940124c5494079e08afd2e12adf72eff3` |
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
  n0 -- "85 frames" --> n1
  n1 -- "70 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `96:dd:30:50:1f:10` | `generator` (built from `client-image/`) | 89 | 70 | Docker, while the lab ran |
| Server | `203.0.113.10` | `22:e7:fe:fa:ba:2d` | `victim` (built from `dc-image/`) | 70 | 85 | Docker, while the lab ran |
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

30 of 159 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.030 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.030 s ARP 203.0.113.10 is at 22:e7:fe:fa:ba:2d
  p0->>p1: [4] 0.030 s TCP 60490 → 445 [SYN]
  p0->>p1: [9] 0.033 s TCP 37682 → 389 [SYN]
  p0->>p2: [18] 1.002 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.040 s TCP 35736 → 88 [SYN]
  p0->>p1: [23] 3.040 s KRB5 AS-REQ
  p1-->>p0: [25] 3.045 s KRB5 KRB Error: KRB5KDC_ERR_PREAUTH_REQUIRED
  p0->>p1: [30] 3.049 s TCP 35750 → 88 [SYN]
  p0->>p1: [33] 3.049 s KRB5 AS-REQ
  p1-->>p0: [35] 3.062 s KRB5 AS-REP
  p0->>p1: [40] 3.093 s TCP 60496 → 445 [SYN]
  p0->>p1: [43] 3.093 s SMB2 Negotiate Protocol Request
  p1-->>p0: [45] 3.108 s SMB2 Negotiate Protocol Response
  p0->>p1: [47] 3.110 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [48] 3.112 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [49] 3.112 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST…
  p1-->>p0: [50] 3.126 s SMB2 Session Setup Response
  p0->>p1: [51] 3.127 s SMB2 Tree Connect Request Tree: \\203.0.113.10\IPC$
  p1-->>p0: [52] 3.130 s SMB2 Tree Connect Response
  p0->>p1: [53] 3.130 s SMB2 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \203.0…
  p1-->>p0: [54] 3.130 s SMB2 Ioctl Response, Error: STATUS_NOT_FOUND
  p0->>p1: [55] 3.130 s SMB2 Tree Disconnect Request
  p1-->>p0: [56] 3.131 s SMB2 Tree Disconnect Response
  p0->>p1: [57] 3.131 s SMB2 Tree Connect Request Tree: \\203.0.113.10\sysvol
  p1-->>p0: [58] 3.131 s SMB2 Tree Connect Response
  p0->>p1: [59] 3.132 s SMB2 Create Request File:
  p1-->>p0: [60] 3.132 s SMB2 Create Response File:
  Note over p0,p1: 129 more frame(s) not drawn, 54 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 65, 75]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 78
  "TCP" : 62
  "LDAP" : 10
  "ARP" : 5
  "KRB5" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:159 bytes:25490
  arp                                    frames:5 bytes:210
  ip                                     frames:154 bytes:25280
    tcp                                  frames:154 bytes:25280
      kerberos                           frames:4 bytes:2755
      nbss                               frames:78 bytes:16716
        smb2                             frames:78 bytes:16716
          data                           frames:2 bytes:410
      ldap                               frames:10 bytes:1589
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              69 13 kB          85 12 kB         154 25 kB         0.029960000         3.3107
```

Packets (first 40 of 159) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 96:dd:30:50:1f:10 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.029908 96:dd:30:50:1f:10 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.029951 22:e7:fe:fa:ba:2d → 96:dd:30:50:1f:10 ARP 42 203.0.113.10 is at 22:e7:fe:fa:ba:2d
    4   0.029960 203.0.113.32 → 203.0.113.10 TCP 74 60490 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137462809 TSecr=0 WS=1024
    5   0.029984 203.0.113.10 → 203.0.113.32 TCP 74 445 → 60490 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560086834 TSecr=3137462809 WS=1024
    6   0.030006 203.0.113.32 → 203.0.113.10 TCP 66 60490 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137462809 TSecr=2560086834
    7   0.030087 203.0.113.32 → 203.0.113.10 TCP 66 60490 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137462810 TSecr=2560086834
    8   0.031023 203.0.113.10 → 203.0.113.32 TCP 66 445 → 60490 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560086836 TSecr=3137462810
    9   0.032682 203.0.113.32 → 203.0.113.10 TCP 74 37682 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137462812 TSecr=0 WS=1024
   10   0.032712 203.0.113.10 → 203.0.113.32 TCP 74 389 → 37682 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560086837 TSecr=3137462812 WS=1024
   11   0.032730 203.0.113.32 → 203.0.113.10 TCP 66 37682 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137462812 TSecr=2560086837
   12   0.032769 203.0.113.32 → 203.0.113.10 TCP 66 37682 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137462812 TSecr=2560086837
   13   0.033025 203.0.113.10 → 203.0.113.32 TCP 66 389 → 37682 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560086838 TSecr=3137462812
   14   0.036355 203.0.113.10 → 203.0.113.32 TCP 66 389 → 37682 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560086841 TSecr=3137462812
   15   0.036382 203.0.113.32 → 203.0.113.10 TCP 66 37682 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137462816 TSecr=2560086841
   16   0.038875 203.0.113.10 → 203.0.113.32 TCP 66 445 → 60490 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560086843 TSecr=3137462810
   17   0.038903 203.0.113.32 → 203.0.113.10 TCP 66 60490 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137462818 TSecr=2560086843
   18   1.001583 96:dd:30:50:1f:10 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.000942 96:dd:30:50:1f:10 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.039894 203.0.113.32 → 203.0.113.10 TCP 74 35736 → 88 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137465819 TSecr=0 WS=1024
   21   3.039942 203.0.113.10 → 203.0.113.32 TCP 74 88 → 35736 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560089844 TSecr=3137465819 WS=1024
   22   3.039966 203.0.113.32 → 203.0.113.10 TCP 66 35736 → 88 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137465819 TSecr=2560089844
   23   3.040031 203.0.113.32 → 203.0.113.10 KRB5 255 AS-REQ
   24   3.040038 203.0.113.10 → 203.0.113.32 TCP 66 88 → 35736 [ACK] Seq=1 Ack=190 Win=65536 Len=0 TSval=2560089845 TSecr=3137465820
   25   3.044881 203.0.113.10 → 203.0.113.32 KRB5 440 KRB Error: KRB5KDC_ERR_PREAUTH_REQUIRED
   26   3.044900 203.0.113.32 → 203.0.113.10 TCP 66 35736 → 88 [ACK] Seq=190 Ack=375 Win=64512 Len=0 TSval=3137465824 TSecr=2560089849
   27   3.044921 203.0.113.32 → 203.0.113.10 TCP 66 35736 → 88 [FIN, ACK] Seq=190 Ack=375 Win=64512 Len=0 TSval=3137465824 TSecr=2560089849
   28   3.044948 203.0.113.10 → 203.0.113.32 TCP 66 88 → 35736 [FIN, ACK] Seq=375 Ack=191 Win=65536 Len=0 TSval=2560089849 TSecr=3137465824
   29   3.044957 203.0.113.32 → 203.0.113.10 TCP 66 35736 → 88 [ACK] Seq=191 Ack=376 Win=64512 Len=0 TSval=3137465824 TSecr=2560089849
   30   3.048974 203.0.113.32 → 203.0.113.10 TCP 74 35750 → 88 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137465828 TSecr=0 WS=1024
   31   3.049000 203.0.113.10 → 203.0.113.32 TCP 74 88 → 35750 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560089853 TSecr=3137465828 WS=1024
   32   3.049016 203.0.113.32 → 203.0.113.10 TCP 66 35750 → 88 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137465829 TSecr=2560089853
   33   3.049033 203.0.113.32 → 203.0.113.10 KRB5 335 AS-REQ
   34   3.049035 203.0.113.10 → 203.0.113.32 TCP 66 88 → 35750 [ACK] Seq=1 Ack=270 Win=65536 Len=0 TSval=2560089854 TSecr=3137465829
   35   3.062410 203.0.113.10 → 203.0.113.32 KRB5 1725 AS-REP
   36   3.062438 203.0.113.32 → 203.0.113.10 TCP 66 35750 → 88 [ACK] Seq=270 Ack=1660 Win=68608 Len=0 TSval=3137465842 TSecr=2560089867
   37   3.062456 203.0.113.32 → 203.0.113.10 TCP 66 35750 → 88 [FIN, ACK] Seq=270 Ack=1660 Win=68608 Len=0 TSval=3137465842 TSecr=2560089867
   38   3.062484 203.0.113.10 → 203.0.113.32 TCP 66 88 → 35750 [FIN, ACK] Seq=1660 Ack=271 Win=65536 Len=0 TSval=2560089867 TSecr=3137465842
   39   3.062503 203.0.113.32 → 203.0.113.10 TCP 66 35750 → 88 [ACK] Seq=271 Ack=1661 Win=68608 Len=0 TSval=3137465842 TSecr=2560089867
   40   3.092774 203.0.113.32 → 203.0.113.10 TCP 74 60496 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137465872 TSecr=0 WS=1024
… 119 more
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

Normal domain activity on the same DC: Kerberos AS/TGS logon (kinit), smbclient sysvol listing and file write/read, an LDAP labuser lookup, and a samba-tool query. No DRSUAPI opnum 3 and no SVCCTL CreateServiceW: the attack markers are absent.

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
  {"filter": "kerberos", "min": 1, "endpoints": 2, "claim": "Kerberos AS/TGS logon"},
  {"filter": "smb2", "min": 1, "endpoints": 2, "claim": "normal SMB share access"},
  {"filter": "ldap", "min": 1, "claim": "LDAP user lookup"},
  {"filter": "drsuapi.opnum == 3", "max": 0, "claim": "no DCSync replication in benign traffic"},
  {"filter": "svcctl.opnum == 12", "max": 0, "claim": "no remote service creation in benign traffic"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 159 frames (1..20000)
- PASS 'kerberos' matches 4 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2 [claim: Kerberos AS/TGS logon]
- PASS 'smb2' matches 78 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2 [claim: normal SMB share access]
- PASS 'ldap' matches 10 frame(s), expected 1..∞ [claim: LDAP user lookup]
- PASS 'drsuapi.opnum == 3' matches 0 frame(s), expected 0..0 [claim: no DCSync replication in benign traffic]
- PASS 'svcctl.opnum == 12' matches 0 frame(s), expected 0..0 [claim: no remote service creation in benign traffic]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim benign` |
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

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
  # search result
  search: 2
  result: 0 Success
  
  # numResponses: 2
  # numEntries: 1
  (rc=0)
  ERROR(ldb): uncaught exception - 00002020: Operation unavailable without authentication
    File "/usr/lib/python3/dist-packages/samba/netcmd/__init__.py", line 185, in _run
      return self.run(*args, **kwargs)
             ^^^^^^^^^^^^^^^^^^^^^^^^^
    File "/usr/lib/python3/dist-packages/samba/netcmd/user.py", line 505, in run
      res = samdb.search(search_dn,
            ^^^^^^^^^^^^^^^^^^^^^^^
[gen] mode benign complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
