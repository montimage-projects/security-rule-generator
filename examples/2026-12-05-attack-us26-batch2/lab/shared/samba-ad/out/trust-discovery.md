# trust-discovery.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T00:29:02Z; regenerate with: cyberlab doc <lab> trust-discovery.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real Windows-protocol discovery/credential traffic from a Samba AD DC and an impacket domain client, so the batch-2 ATT&CK rules can be re-tested on real packets instead of crafted byte-level traces. |
| Standards | [T1003.006](https://attack.mitre.org/techniques/T1003/006/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1482](https://attack.mitre.org/techniques/T1482/), [T1187](https://attack.mitre.org/techniques/T1187/) |
| Lab | `samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:46:26Z |
| Frames | 87 (ether, pcap) |
| Duration | 3.286212 seconds (first packet 2026-12-05 23:46:17.781799 UTC) |
| Size | 15836 bytes |
| SHA-256 | `67ce1a7ff2f38e1e565a883b13d64704c25aee485434fb1ed54571657fc7aaa5` |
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
  n1 -- "35 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.32` | `4a:e7:68:fa:1d:91` | `generator` (built from `client-image/`) | 52 | 35 | Docker, while the lab ran |
| Server | `203.0.113.10` | `e2:29:56:a6:dd:9e` | `victim` (built from `dc-image/`) | 35 | 48 | Docker, while the lab ran |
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

30 of 87 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.32
  participant p1 as Server<br/>203.0.113.10
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [2] 0.035 s ARP Who has 203.0.113.10? Tell 203.0.113.32
  p1-->>p0: [3] 0.035 s ARP 203.0.113.10 is at e2:29:56:a6:dd:9e
  p0->>p1: [4] 0.035 s TCP 49710 → 445 [SYN]
  p0->>p1: [9] 0.038 s TCP 55414 → 389 [SYN]
  p0->>p2: [18] 1.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.32
  p0->>p1: [20] 3.051 s TCP 55428 → 389 [SYN]
  p0->>p1: [23] 3.051 s LDAP bindRequest(1) #quot;Administrator@LAB.TEST#quot; simple
  p1-->>p0: [25] 3.075 s LDAP bindResponse(1) success
  p0->>p1: [27] 3.076 s LDAP searchRequest(2) #quot;CN=System,DC=lab,DC=test#quot; wholeSu…
  p1-->>p0: [28] 3.076 s LDAP searchResDone(2) success  [0 results]
  p0->>p1: [29] 3.076 s LDAP unbindRequest(3)
  p0->>p1: [33] 3.083 s TCP 42432 → 88 [SYN]
  p0->>p1: [36] 3.083 s KRB5 AS-REQ
  p1-->>p0: [38] 3.090 s KRB5 KRB Error: KRB5KDC_ERR_PREAUTH_REQUIRED
  p0->>p1: [43] 3.094 s TCP 42446 → 88 [SYN]
  p0->>p1: [46] 3.094 s KRB5 AS-REQ
  p1-->>p0: [48] 3.107 s KRB5 AS-REP
  p0->>p1: [53] 3.117 s TCP 55432 → 389 [SYN]
  p0->>p1: [56] 3.117 s TCP 42448 → 88 [SYN]
  p0->>p1: [59] 3.117 s KRB5 TGS-REQ
  p1-->>p0: [61] 3.125 s KRB5 TGS-REP
  p0->>p1: [66] 3.125 s LDAP bindRequest(1) #quot;#lt;ROOT#gt;#quot; sasl
  p1-->>p0: [68] 3.126 s LDAP bindResponse(1) saslBindInProgress
  p0->>p1: [70] 3.126 s LDAP bindRequest(2) #quot;#lt;ROOT#gt;#quot; sasl
  p1-->>p0: [71] 3.126 s LDAP bindResponse(2) saslBindInProgress
  p0->>p1: [72] 3.126 s LDAP bindRequest(3) #quot;#lt;ROOT#gt;#quot; sasl
  p1-->>p0: [73] 3.130 s LDAP bindResponse(3) success
  p0->>p1: [74] 3.130 s LDAP SASL GSS-API Privacy: payload (94 bytes)
  Note over p0,p1: 57 more frame(s) not drawn, 53 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 60, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 61
  "LDAP" : 15
  "KRB5" : 6
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:87 bytes:14420
  arp                                    frames:5 bytes:210
  ip                                     frames:82 bytes:14210
    tcp                                  frames:82 bytes:14210
      ldap                               frames:15 bytes:3473
      kerberos                           frames:6 bytes:6583
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.32         <-> 203.0.113.10              34 6549 bytes      48 7661 bytes      82 14 kB         0.034901000         3.2513
```

Packets (first 40 of 87) (`tshark -n -r trust-discovery.pcap`):

```text
    1   0.000000 4a:e7:68:fa:1d:91 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
    2   0.034820 4a:e7:68:fa:1d:91 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.10? Tell 203.0.113.32
    3   0.034885 e2:29:56:a6:dd:9e → 4a:e7:68:fa:1d:91 ARP 42 203.0.113.10 is at e2:29:56:a6:dd:9e
    4   0.034901 203.0.113.32 → 203.0.113.10 TCP 74 49710 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137426420 TSecr=0 WS=1024
    5   0.034936 203.0.113.10 → 203.0.113.32 TCP 74 445 → 49710 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560050445 TSecr=3137426420 WS=1024
    6   0.034953 203.0.113.32 → 203.0.113.10 TCP 66 49710 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137426420 TSecr=2560050445
    7   0.034983 203.0.113.32 → 203.0.113.10 TCP 66 49710 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137426420 TSecr=2560050445
    8   0.035738 203.0.113.10 → 203.0.113.32 TCP 66 445 → 49710 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560050446 TSecr=3137426420
    9   0.038097 203.0.113.32 → 203.0.113.10 TCP 74 55414 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137426423 TSecr=0 WS=1024
   10   0.038140 203.0.113.10 → 203.0.113.32 TCP 74 389 → 55414 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560050448 TSecr=3137426423 WS=1024
   11   0.038173 203.0.113.32 → 203.0.113.10 TCP 66 55414 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137426423 TSecr=2560050448
   12   0.038229 203.0.113.32 → 203.0.113.10 TCP 66 55414 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137426423 TSecr=2560050448
   13   0.038743 203.0.113.10 → 203.0.113.32 TCP 66 389 → 55414 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560050449 TSecr=3137426423
   14   0.042025 203.0.113.10 → 203.0.113.32 TCP 66 389 → 55414 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560050452 TSecr=3137426423
   15   0.042045 203.0.113.32 → 203.0.113.10 TCP 66 55414 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137426427 TSecr=2560050452
   16   0.046478 203.0.113.10 → 203.0.113.32 TCP 66 445 → 49710 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=2560050456 TSecr=3137426420
   17   0.046535 203.0.113.32 → 203.0.113.10 TCP 66 49710 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3137426431 TSecr=2560050456
   18   1.000572 4a:e7:68:fa:1d:91 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   19   2.001106 4a:e7:68:fa:1d:91 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.32
   20   3.051164 203.0.113.32 → 203.0.113.10 TCP 74 55428 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137429436 TSecr=0 WS=1024
   21   3.051229 203.0.113.10 → 203.0.113.32 TCP 74 389 → 55428 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560053461 TSecr=3137429436 WS=1024
   22   3.051253 203.0.113.32 → 203.0.113.10 TCP 66 55428 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137429436 TSecr=2560053461
   23   3.051304 203.0.113.32 → 203.0.113.10 LDAP 117 bindRequest(1) "Administrator@LAB.TEST" simple 
   24   3.051310 203.0.113.10 → 203.0.113.32 TCP 66 389 → 55428 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=2560053461 TSecr=3137429436
   25   3.075320 203.0.113.10 → 203.0.113.32 LDAP 80 bindResponse(1) success 
   26   3.075360 203.0.113.32 → 203.0.113.10 TCP 66 55428 → 389 [ACK] Seq=52 Ack=15 Win=64512 Len=0 TSval=3137429460 TSecr=2560053485
   27   3.075589 203.0.113.32 → 203.0.113.10 LDAP 198 searchRequest(2) "CN=System,DC=lab,DC=test" wholeSubtree 
   28   3.075853 203.0.113.10 → 203.0.113.32 LDAP 80 searchResDone(2) success  [0 results]
   29   3.076037 203.0.113.32 → 203.0.113.10 LDAP 73 unbindRequest(3) 
   30   3.076081 203.0.113.32 → 203.0.113.10 TCP 66 55428 → 389 [FIN, ACK] Seq=191 Ack=29 Win=64512 Len=0 TSval=3137429461 TSecr=2560053486
   31   3.076094 203.0.113.10 → 203.0.113.32 TCP 66 389 → 55428 [FIN, ACK] Seq=29 Ack=192 Win=65536 Len=0 TSval=2560053486 TSecr=3137429461
   32   3.076133 203.0.113.32 → 203.0.113.10 TCP 66 55428 → 389 [ACK] Seq=192 Ack=30 Win=64512 Len=0 TSval=3137429461 TSecr=2560053486
   33   3.082956 203.0.113.32 → 203.0.113.10 TCP 74 42432 → 88 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3137429468 TSecr=0 WS=1024
   34   3.082982 203.0.113.10 → 203.0.113.32 TCP 74 88 → 42432 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2560053493 TSecr=3137429468 WS=1024
   35   3.082999 203.0.113.32 → 203.0.113.10 TCP 66 42432 → 88 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3137429468 TSecr=2560053493
   36   3.083055 203.0.113.32 → 203.0.113.10 KRB5 255 AS-REQ
   37   3.083057 203.0.113.10 → 203.0.113.32 TCP 66 88 → 42432 [ACK] Seq=1 Ack=190 Win=65536 Len=0 TSval=2560053493 TSecr=3137429468
   38   3.089548 203.0.113.10 → 203.0.113.32 KRB5 440 KRB Error: KRB5KDC_ERR_PREAUTH_REQUIRED
   39   3.089599 203.0.113.32 → 203.0.113.10 TCP 66 42432 → 88 [ACK] Seq=190 Ack=375 Win=64512 Len=0 TSval=3137429474 TSecr=2560053499
   40   3.089624 203.0.113.32 → 203.0.113.10 TCP 66 42432 → 88 [FIN, ACK] Seq=190 Ack=375 Win=64512 Len=0 TSval=3137429474 TSecr=2560053499
… 47 more
```

</details>

## Mechanism: Mechanism — Samba AD DC Windows-protocol markers

### In this trace

`ldapsearch (objectClass=trustedDomain)` with a cleartext simple bind: the search filter string "trustedDomain" is visible on the wire. Then the same search with SASL GSSAPI sign+seal (filter encrypted, shown for contrast) and impacket GetADUsers (LDAP user enumeration). Marker: the cleartext trustedDomain LDAP search.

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
  {"filter": "ldap", "min": 1, "endpoints": 2},
  {"filter": "frame contains \"trustedDomain\"", "min": 1, "claim": "LDAP search filter (objectClass=trustedDomain) in a cleartext simple bind: domain trust discovery (ATT&CK T1482)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 87 frames (1..20000)
- PASS 'ldap' matches 15 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'frame contains "trustedDomain"' matches 1 frame(s), expected 1..∞ [claim: LDAP search filter (objectClass=trustedDomain) in a cleartext simple bind: domain trust discovery (ATT&CK T1482)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode trust-discovery"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/trust-discovery.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/trust-discovery.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket client; timing, framing and refusals are real, which crafted traces cannot show).
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.10 = the Samba DC (dc.lab.test); 203.0.113.32 = the domain client. RFC 5737 TEST-NET addresses used for deterministic Kerberos/DNS/LDAP configuration, not as IoCs.
- **Command:** `cyberlab run <lab> trust-discovery`
- **Environment:** `MODE=trust-discovery`, `PCAP=trust-discovery`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/trust-discovery.pcap host 203.0.113.32` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim trust-discovery` |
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

Generator output (last 15 lines of [`trust-discovery.generator.log`](trust-discovery.generator.log)):

```text
  #
  
  # search result
  search: 4
  result: 0 Success
  
  # numResponses: 1
  (rc=0)
-- impacket GetADUsers (LDAP) for contrast:
+ imp GetADUsers -all LAB.TEST/Administrator:Passw0rd!Lab123 -dc-ip 203.0.113.10
  Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies 
  
  [-] list index out of range
  (rc=0)
[gen] mode trust-discovery complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> trust-discovery` with the copy as `<lab-dir>`. It regenerates `out/trust-discovery.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
