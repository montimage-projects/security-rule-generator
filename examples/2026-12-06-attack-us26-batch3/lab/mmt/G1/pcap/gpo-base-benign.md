# gpo-base-benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:53:24Z; regenerate with: cyberlab doc <lab> gpo-base-benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real/reimplemented AD protocol traffic (SMB, WINREG, DCERPC/DRSUAPI, LDAP) from a Samba AD DC and an impacket 0.12.0 domain client, so the batch-3 ATT&CK NetworkEnterprise-US26 G1 detection rules can be tested on genuine packets. Re-addressed copy of the batch-2 samba-ad lab (203.0.113.96/27). |
| Standards | [T1039](https://attack.mitre.org/techniques/T1039/), [T1112](https://attack.mitre.org/techniques/T1112/), [T1207](https://attack.mitre.org/techniques/T1207/), [T1615](https://attack.mitre.org/techniques/T1615/) |
| Lab | `lab-samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:53:23Z |
| Frames | 45 (ether, pcap) |
| Duration | 3.104283 seconds (first packet 2026-12-06 08:53:15.204079 UTC) |
| Size | 4572 bytes |
| SHA-256 | `c5af3814ff92adbf5690d2c5720944953684a0ec07d23eb02c85f1d8474b9fd7` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.110`** (lab service `generator`, built from `client-image/`) talks to **Server `203.0.113.100`** (lab service `victim`, built from `dc-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.110<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>203.0.113.100<br/>service victim<br/>built from dc-image/"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "24 frames" --> n1
  n1 -- "17 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.110` | `da:d3:8b:d1:d4:67` | `generator` (built from `client-image/`) | 28 | 17 | Docker, while the lab ran |
| Server | `203.0.113.100` | `7a:54:4b:b3:b9:b7` | `victim` (built from `dc-image/`) | 17 | 24 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 4 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.100` (`victim`), `203.0.113.110` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1039](https://attack.mitre.org/techniques/T1039/) | Data from Network Shared Drive (Collection) |
| ATT&CK technique | [T1112](https://attack.mitre.org/techniques/T1112/) | Modify Registry (Defense Evasion) |
| ATT&CK technique | [T1207](https://attack.mitre.org/techniques/T1207/) | Rogue Domain Controller / DCShadow (Defense Evasion) |
| ATT&CK technique | [T1615](https://attack.mitre.org/techniques/T1615/) | Group Policy Discovery (Discovery). CVE none (generic techniques). CWE/CAPEC not checked (calling-agent request derives from the dataset ATT&CK ids). |

> Entries marked *not checked* could not be opened at their official source when the brief was written: confirm them before relying on them.

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** impacket 0.12.0 client tools (reg = MS-RRP) and smbclient/ldapsearch/ldapadd issue the real client requests documented at attack.mitre.org and in impacket dcerpc/v5 (rrp.py, drsuapi.py). DCShadow is a reimplementation (impacket has no DRSReplicaAdd): a DRSUAPI bind + raw IDL_DRSReplicaAdd opnum-5 request plus an LDAP add of a rogue nTDSDSA object, reproducing the mimikatz lsadump::dcshadow wire markers. Departures: synthetic throwaway realm LAB.TEST and credentials; no exploit/shellcode; decoy "files of interest" are inert text stubs; registry writes and the rogue-DC registration are refused by Samba (the request PDU is the marker).

## What it contains

- **Protocol:** DCE/RPC over ncacn_ip_tcp (epmapper TCP 135 + dynamic) and over SMB2 named pipes (TCP 445 \\winreg, DRSUAPI); LDAP (TCP 389); SMB2 (TCP 445); Kerberos (TCP 88). Cleartext (no TLS; SMB signing on, SMB encryption off server-side so RPC/pipe markers stay visible).
- **Made for:** calling agent (issue #91 batch-3 rule writers, Snort 3 / Suricata 7 / MMT-Security). The client request on the wire is the detection marker; the DC answers or refuses.
- **Mission scope:** AD protocol markers for Collection/Discovery/Defense-Evasion techniques T1039 (SMB file collection), T1112 (remote registry modify, MS-RRP/WINREG), T1207 (DCShadow rogue DC, MS-DRSR), T1615 (Group Policy discovery) against a real Samba Active Directory Domain Controller, for security-rule-generator #91 batch-3 group G1.
- **Tool version:** impacket = 0.12.0 (pip impacket==0.12.0, released 2024-05, inside the US26 2024-01..2026-05 window); Samba = 4.19.5 (Ubuntu 24.04 samba package); smbclient/ldap-utils from Debian 12.
- **Era:** 2024-05..2026-05

### Exchange

19 of 45 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.110
  participant p1 as Server<br/>203.0.113.100
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.110
  p0->>p2: [2] 0.043 s ARP Who has 203.0.113.100? Tell 203.0.113.110
  p1-->>p0: [3] 0.043 s ARP 203.0.113.100 is at 7a:54:4b:b3:b9:b7
  p0->>p1: [4] 0.043 s TCP 44360 → 445 [SYN]
  p0->>p1: [9] 0.046 s TCP 42236 → 389 [SYN]
  p0->>p2: [18] 1.000 s ARP ARP Announcement for 203.0.113.110
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.110
  p0->>p1: [20] 3.059 s TCP 42244 → 389 [SYN]
  p0->>p1: [23] 3.060 s LDAP bindRequest(1) #quot;Administrator@LAB.TEST#quot; simple
  p1-->>p0: [25] 3.085 s LDAP bindResponse(1) success
  p0->>p1: [27] 3.085 s LDAP searchRequest(2) #quot;CN=#123;31B2F340-016D-11D2-945F-00C04…
  p1-->>p0: [28] 3.086 s LDAP searchResEntry(2) #quot;CN=#123;31B2F340-016D-11D2-945F-00C0…
  p0->>p1: [29] 3.086 s LDAP unbindRequest(3)
  p0->>p1: [33] 3.096 s TCP 42254 → 389 [SYN]
  p0->>p1: [36] 3.096 s LDAP bindRequest(1) #quot;Administrator@LAB.TEST#quot; simple
  p1-->>p0: [38] 3.104 s LDAP bindResponse(1) success
  p0->>p1: [40] 3.104 s LDAP searchRequest(2) #quot;CN=#123;6AC1786C-016F-11D2-945F-00C04…
  p1-->>p0: [41] 3.104 s LDAP searchResEntry(2) #quot;CN=#123;6AC1786C-016F-11D2-945F-00C0…
  p0->>p1: [42] 3.104 s LDAP unbindRequest(3)
  Note over p0,p1: 26 more frame(s) not drawn, 26 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 26]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 30
  "LDAP" : 10
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:45 bytes:3828
  arp                                    frames:5 bytes:210
  ip                                     frames:40 bytes:3618
    tcp                                  frames:40 bytes:3618
      ldap                               frames:10 bytes:1574
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.110        <-> 203.0.113.100             16 1562 bytes      24 2056 bytes      40 3618 bytes     0.043288000         3.0610
```

Packets (first 40 of 45) (`tshark -n -r gpo-base-benign.pcap`):

```text
    1   0.000000 da:d3:8b:d1:d4:67 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
    2   0.043206 da:d3:8b:d1:d4:67 → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.100? Tell 203.0.113.110
    3   0.043272 7a:54:4b:b3:b9:b7 → da:d3:8b:d1:d4:67 ARP 42 203.0.113.100 is at 7a:54:4b:b3:b9:b7
    4   0.043288 203.0.113.110 → 203.0.113.100 TCP 74 44360 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482746803 TSecr=0 WS=1024
    5   0.043313 203.0.113.100 → 203.0.113.110 TCP 74 445 → 44360 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916285482 TSecr=3482746803 WS=1024
    6   0.043332 203.0.113.110 → 203.0.113.100 TCP 66 44360 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482746803 TSecr=916285482
    7   0.043370 203.0.113.110 → 203.0.113.100 TCP 66 44360 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482746803 TSecr=916285482
    8   0.043454 203.0.113.100 → 203.0.113.110 TCP 66 445 → 44360 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916285483 TSecr=3482746803
    9   0.045972 203.0.113.110 → 203.0.113.100 TCP 74 42236 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482746806 TSecr=0 WS=1024
   10   0.045997 203.0.113.100 → 203.0.113.110 TCP 74 389 → 42236 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916285485 TSecr=3482746806 WS=1024
   11   0.046010 203.0.113.110 → 203.0.113.100 TCP 66 42236 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482746806 TSecr=916285485
   12   0.046123 203.0.113.110 → 203.0.113.100 TCP 66 42236 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482746806 TSecr=916285485
   13   0.046454 203.0.113.100 → 203.0.113.110 TCP 66 389 → 42236 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916285486 TSecr=3482746806
   14   0.049328 203.0.113.100 → 203.0.113.110 TCP 66 389 → 42236 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916285488 TSecr=3482746806
   15   0.049403 203.0.113.110 → 203.0.113.100 TCP 66 42236 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3482746809 TSecr=916285488
   16   0.052753 203.0.113.100 → 203.0.113.110 TCP 66 445 → 44360 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916285492 TSecr=3482746803
   17   0.052787 203.0.113.110 → 203.0.113.100 TCP 66 44360 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3482746813 TSecr=916285492
   18   1.000399 da:d3:8b:d1:d4:67 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
   19   2.000831 da:d3:8b:d1:d4:67 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
   20   3.059400 203.0.113.110 → 203.0.113.100 TCP 74 42244 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482749819 TSecr=0 WS=1024
   21   3.059463 203.0.113.100 → 203.0.113.110 TCP 74 389 → 42244 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916288498 TSecr=3482749819 WS=1024
   22   3.059500 203.0.113.110 → 203.0.113.100 TCP 66 42244 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482749820 TSecr=916288498
   23   3.059624 203.0.113.110 → 203.0.113.100 LDAP 117 bindRequest(1) "Administrator@LAB.TEST" simple 
   24   3.059637 203.0.113.100 → 203.0.113.110 TCP 66 389 → 42244 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=916288499 TSecr=3482749820
   25   3.085257 203.0.113.100 → 203.0.113.110 LDAP 80 bindResponse(1) success 
   26   3.085360 203.0.113.110 → 203.0.113.100 TCP 66 42244 → 389 [ACK] Seq=52 Ack=15 Win=64512 Len=0 TSval=3482749845 TSecr=916288524
   27   3.085449 203.0.113.110 → 203.0.113.100 LDAP 216 searchRequest(2) "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test" baseObject 
   28   3.085944 203.0.113.100 → 203.0.113.110 LDAP 289 searchResEntry(2) "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test"  | searchResDone(2) success  [1 result]
   29   3.086026 203.0.113.110 → 203.0.113.100 LDAP 73 unbindRequest(3) 
   30   3.086034 203.0.113.110 → 203.0.113.100 TCP 66 42244 → 389 [FIN, ACK] Seq=209 Ack=238 Win=64512 Len=0 TSval=3482749846 TSecr=916288525
   31   3.086078 203.0.113.100 → 203.0.113.110 TCP 66 389 → 42244 [FIN, ACK] Seq=238 Ack=210 Win=65536 Len=0 TSval=916288525 TSecr=3482749846
   32   3.086107 203.0.113.110 → 203.0.113.100 TCP 66 42244 → 389 [ACK] Seq=210 Ack=239 Win=64512 Len=0 TSval=3482749846 TSecr=916288525
   33   3.095887 203.0.113.110 → 203.0.113.100 TCP 74 42254 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482749856 TSecr=0 WS=1024
   34   3.095914 203.0.113.100 → 203.0.113.110 TCP 74 389 → 42254 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916288535 TSecr=3482749856 WS=1024
   35   3.095937 203.0.113.110 → 203.0.113.100 TCP 66 42254 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482749856 TSecr=916288535
   36   3.096037 203.0.113.110 → 203.0.113.100 LDAP 117 bindRequest(1) "Administrator@LAB.TEST" simple 
   37   3.096041 203.0.113.100 → 203.0.113.110 TCP 66 389 → 42254 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=916288535 TSecr=3482749856
   38   3.103564 203.0.113.100 → 203.0.113.110 LDAP 80 bindResponse(1) success 
   39   3.103592 203.0.113.110 → 203.0.113.100 TCP 66 42254 → 389 [ACK] Seq=52 Ack=15 Win=64512 Len=0 TSval=3482749864 TSecr=916288543
   40   3.103683 203.0.113.110 → 203.0.113.100 LDAP 240 searchRequest(2) "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=test" baseObject
… 5 more
```

</details>

## Mechanism: samba-ad (attack-us26-b3 G1) — mechanism

### In this trace

_`mechanism.md` has no `## gpo-base-benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- T1039 Data from Network Shared Drive — https://attack.mitre.org/techniques/T1039/
- T1112 Modify Registry — https://attack.mitre.org/techniques/T1112/
- T1207 Rogue Domain Controller (DCShadow) — https://attack.mitre.org/techniques/T1207/
- T1615 Group Policy Discovery — https://attack.mitre.org/techniques/T1615/
- MS-RRP (Windows Remote Registry Protocol); MS-DRSR (Directory Replication Service); impacket https://github.com/fortra/impacket

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ldap", "min": 1, "endpoints": 2},
  {"filter": "ldap.scope == 0", "min": 2, "claim": "base-scope LDAP reads of GPO objects"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 45 frames (1..20000)
- PASS 'ldap' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'ldap.scope == 0' matches 2 frame(s), expected 2..∞ [claim: base-scope LDAP reads of GPO objects]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode gpo-base-benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/gpo-base-benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/gpo-base-benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket/smbclient/ldap client; timing, framing and refusals are real). DCShadow and (partly) winreg are reimplementations because the dataset tool (mimikatz / Windows reg) is Windows-only; the wire markers are reproduced from public sources.
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST, [data] share); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.100 = the Samba DC (dc.lab.test); 203.0.113.110 = the domain client. RFC 5737 TEST-NET addresses, not IoCs.
- **Command:** `cyberlab run <lab> gpo-base-benign`
- **Environment:** `MODE=gpo-base-benign`, `PCAP=gpo-base-benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/gpo-base-benign.pcap host 203.0.113.110` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim gpo-base-benign` |
| victim | built from `dc-image/Dockerfile` | the image's default command |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| generator | `client-image/Dockerfile` | — | `—` | — | https://github.com/fortra/impacket |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-mmt-g1-samba-ad-victim:latest` | `sha256:3c008d6bd61d` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-mmt-g1-samba-ad-generator:latest` | `sha256:aaf8d19341be` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | `sha256:10e4e5c703ae` | `ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` | linux/arm64/v8 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `1d9f6dd39b6e9d4d…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `ac3617766d493210…` | same |
| [`client-image/dcshadow.ldif`](../client-image/dcshadow.ldif) | `9475ed4c340a116c…` | same |
| [`client-image/drsuapi_dcshadow.py`](../client-image/drsuapi_dcshadow.py) | `31b6d0ffeb1b1892…` | same |
| [`client-image/drsuapi_getncchanges.py`](../client-image/drsuapi_getncchanges.py) | `a2ac4dda5f95bc67…` | same |
| [`client-image/drsuapi_nopriv.py`](../client-image/drsuapi_nopriv.py) | `9dc556b661208f7e…` | same |
| [`client-image/krb5.conf`](../client-image/krb5.conf) | `bc75bf4b7d082b28…` | same |
| [`client-image/run.sh`](../client-image/run.sh) | `bc33ce1e182efbc7…` | same |
| [`client-image/winreg_modify.py`](../client-image/winreg_modify.py) | `399b65cc98025bae…` | same |
| [`dc-image/Dockerfile`](../dc-image/Dockerfile) | `4e3eaec6679319e1…` | same |
| [`dc-image/entrypoint.sh`](../dc-image/entrypoint.sh) | `6151c539e3eea26b…` | same |

Generator output (last 15 lines of [`gpo-base-benign.generator.log`](gpo-base-benign.generator.log)):

```text
  # {6AC1786C-016F-11D2-945F-00C04FB984F9}, Policies, System, lab.test
  dn: CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=lab,DC=
   test
  versionNumber: 0
  gPCFileSysPath: \\lab.test\sysvol\lab.test\Policies\{6AC1786C-016F-11D2-945F-0
   0C04FB984F9}
  
  # search result
  search: 2
  result: 0 Success
  
  # numResponses: 2
  # numEntries: 1
  (rc=0)
[gen] mode gpo-base-benign complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`lab-samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> gpo-base-benign` with the copy as `<lab-dir>`. It regenerates `out/gpo-base-benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
