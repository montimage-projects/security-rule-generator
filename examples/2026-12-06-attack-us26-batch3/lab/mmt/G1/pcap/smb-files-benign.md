# smb-files-benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:52:41Z; regenerate with: cyberlab doc <lab> smb-files-benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | Produce real/reimplemented AD protocol traffic (SMB, WINREG, DCERPC/DRSUAPI, LDAP) from a Samba AD DC and an impacket 0.12.0 domain client, so the batch-3 ATT&CK NetworkEnterprise-US26 G1 detection rules can be tested on genuine packets. Re-addressed copy of the batch-2 samba-ad lab (203.0.113.96/27). |
| Standards | [T1039](https://attack.mitre.org/techniques/T1039/), [T1112](https://attack.mitre.org/techniques/T1112/), [T1207](https://attack.mitre.org/techniques/T1207/), [T1615](https://attack.mitre.org/techniques/T1615/) |
| Lab | `lab-samba-ad` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:52:39Z |
| Frames | 101 (ether, pcap) |
| Duration | 3.179107 seconds (first packet 2026-12-06 08:52:31.172081 UTC) |
| Size | 19017 bytes |
| SHA-256 | `36dadfba8c1fc3fd08cd4c4b177ced02b5aff3b1811e5d4c58f8f44555e1f1b7` |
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
  n0 -- "49 frames" --> n1
  n1 -- "48 frames" --> n0
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.110` | `7a:fd:86:0a:eb:aa` | `generator` (built from `client-image/`) | 53 | 48 | Docker, while the lab ran |
| Server | `203.0.113.100` | `06:4b:1b:92:28:c5` | `victim` (built from `dc-image/`) | 48 | 49 | Docker, while the lab ran |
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

30 of 101 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.110
  participant p1 as Server<br/>203.0.113.100
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p0->>p2: [1] 0.000 s ARP ARP Announcement for 203.0.113.110
  p0->>p2: [2] 0.038 s ARP Who has 203.0.113.100? Tell 203.0.113.110
  p1-->>p0: [3] 0.038 s ARP 203.0.113.100 is at 06:4b:1b:92:28:c5
  p0->>p1: [4] 0.038 s TCP 40084 → 445 [SYN]
  p0->>p1: [9] 0.041 s TCP 36426 → 389 [SYN]
  p0->>p2: [18] 1.002 s ARP ARP Announcement for 203.0.113.110
  p0->>p2: [19] 2.001 s ARP ARP Announcement for 203.0.113.110
  p0->>p1: [20] 3.083 s TCP 54316 → 445 [SYN]
  p0->>p1: [23] 3.083 s SMB2 Negotiate Protocol Request
  p1-->>p0: [25] 3.107 s SMB2 Negotiate Protocol Response
  p0->>p1: [27] 3.109 s SMB2 Session Setup Request, NTLMSSP_NEGOTIATE
  p1-->>p0: [28] 3.113 s SMB2 Session Setup Response, Error: STATUS_MORE_PROCESSI…
  p0->>p1: [29] 3.113 s SMB2 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST…
  p1-->>p0: [31] 3.162 s SMB2 Session Setup Response
  p0->>p1: [32] 3.163 s SMB2 Tree Connect Request Tree: \\203.0.113.100\IPC$
  p1-->>p0: [34] 3.166 s SMB2 Tree Connect Response
  p0->>p1: [35] 3.167 s SMB2 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \203.0…
  p1-->>p0: [36] 3.167 s SMB2 Ioctl Response, Error: STATUS_NOT_FOUND
  p0->>p1: [37] 3.167 s SMB2 Tree Disconnect Request
  p1-->>p0: [38] 3.167 s SMB2 Tree Disconnect Response
  p0->>p1: [39] 3.167 s SMB2 Tree Connect Request Tree: \\203.0.113.100\data
  p1-->>p0: [40] 3.168 s SMB2 Tree Connect Response
  p0->>p1: [41] 3.168 s SMB2 Create Request File:
  p1-->>p0: [42] 3.169 s SMB2 Create Response File:
  p0->>p1: [43] 3.169 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [44] 3.169 s SMB2 Find Response SMB2_FIND_ID_BOTH_DIRECTORY_INFO Patt…
  p0->>p1: [45] 3.170 s SMB2 Find Request File:  SMB2_FIND_ID_BOTH_DIRECTORY_INF…
  p1-->>p0: [46] 3.170 s SMB2 Find Response, Error: STATUS_NO_MORE_FILES SMB2_FIN…
  p0->>p1: [47] 3.170 s SMB2 Close Request File:
  p1-->>p0: [48] 3.170 s SMB2 Close Response
  Note over p0,p1: 71 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 82]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMB2" : 72
  "TCP" : 24
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:101 bytes:17377
  arp                                    frames:5 bytes:210
  ip                                     frames:96 bytes:17167
    tcp                                  frames:96 bytes:17167
      nbss                               frames:72 bytes:15535
        smb2                             frames:72 bytes:15535
          data                           frames:3 bytes:640
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.110        <-> 203.0.113.100             47 9223 bytes      49 7944 bytes      96 17 kB         0.037746000         3.1414
```

Packets (first 40 of 101) (`tshark -n -r smb-files-benign.pcap`):

```text
    1   0.000000 7a:fd:86:0a:eb:aa → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
    2   0.037648 7a:fd:86:0a:eb:aa → ff:ff:ff:ff:ff:ff ARP 42 Who has 203.0.113.100? Tell 203.0.113.110
    3   0.037728 06:4b:1b:92:28:c5 → 7a:fd:86:0a:eb:aa ARP 42 203.0.113.100 is at 06:4b:1b:92:28:c5
    4   0.037746 203.0.113.110 → 203.0.113.100 TCP 74 40084 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482702766 TSecr=0 WS=1024
    5   0.037792 203.0.113.100 → 203.0.113.110 TCP 74 445 → 40084 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916241445 TSecr=3482702766 WS=1024
    6   0.037832 203.0.113.110 → 203.0.113.100 TCP 66 40084 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482702766 TSecr=916241445
    7   0.037883 203.0.113.110 → 203.0.113.100 TCP 66 40084 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482702766 TSecr=916241445
    8   0.038456 203.0.113.100 → 203.0.113.110 TCP 66 445 → 40084 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916241446 TSecr=3482702766
    9   0.040942 203.0.113.110 → 203.0.113.100 TCP 74 36426 → 389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482702769 TSecr=0 WS=1024
   10   0.040962 203.0.113.100 → 203.0.113.110 TCP 74 389 → 36426 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916241448 TSecr=3482702769 WS=1024
   11   0.040978 203.0.113.110 → 203.0.113.100 TCP 66 36426 → 389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482702769 TSecr=916241448
   12   0.041026 203.0.113.110 → 203.0.113.100 TCP 66 36426 → 389 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482702769 TSecr=916241448
   13   0.042455 203.0.113.100 → 203.0.113.110 TCP 66 389 → 36426 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916241450 TSecr=3482702769
   14   0.046108 203.0.113.100 → 203.0.113.110 TCP 66 389 → 36426 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916241453 TSecr=3482702769
   15   0.046164 203.0.113.110 → 203.0.113.100 TCP 66 36426 → 389 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3482702774 TSecr=916241453
   16   0.050052 203.0.113.100 → 203.0.113.110 TCP 66 445 → 40084 [FIN, ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=916241457 TSecr=3482702766
   17   0.050113 203.0.113.110 → 203.0.113.100 TCP 66 40084 → 445 [ACK] Seq=2 Ack=2 Win=64512 Len=0 TSval=3482702778 TSecr=916241457
   18   1.001591 7a:fd:86:0a:eb:aa → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
   19   2.001328 7a:fd:86:0a:eb:aa → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 203.0.113.110
   20   3.082704 203.0.113.110 → 203.0.113.100 TCP 74 54316 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3482705811 TSecr=0 WS=1024
   21   3.082755 203.0.113.100 → 203.0.113.110 TCP 74 445 → 54316 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=916244490 TSecr=3482705811 WS=1024
   22   3.082770 203.0.113.110 → 203.0.113.100 TCP 66 54316 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3482705811 TSecr=916244490
   23   3.082918 203.0.113.110 → 203.0.113.100 SMB2 304 Negotiate Protocol Request
   24   3.082924 203.0.113.100 → 203.0.113.110 TCP 66 445 → 54316 [ACK] Seq=1 Ack=239 Win=65536 Len=0 TSval=916244490 TSecr=3482705811
   25   3.106638 203.0.113.100 → 203.0.113.110 SMB2 354 Negotiate Protocol Response
   26   3.106745 203.0.113.110 → 203.0.113.100 TCP 66 54316 → 445 [ACK] Seq=239 Ack=289 Win=64512 Len=0 TSval=3482705835 TSecr=916244514
   27   3.108999 203.0.113.110 → 203.0.113.100 SMB2 232 Session Setup Request, NTLMSSP_NEGOTIATE
   28   3.112988 203.0.113.100 → 203.0.113.110 SMB2 315 Session Setup Response, Error: STATUS_MORE_PROCESSING_REQUIRED, NTLMSSP_CHALLENGE
   29   3.113237 203.0.113.110 → 203.0.113.100 SMB2 632 Session Setup Request, NTLMSSP_AUTH, User: LAB.TEST\Administrator
   30   3.153475 203.0.113.100 → 203.0.113.110 TCP 66 445 → 54316 [ACK] Seq=538 Ack=971 Win=65536 Len=0 TSval=916244561 TSecr=3482705841
   31   3.162340 203.0.113.100 → 203.0.113.110 SMB2 171 Session Setup Response
   32   3.162729 203.0.113.110 → 203.0.113.100 SMB2 182 Tree Connect Request Tree: \\203.0.113.100\IPC$
   33   3.162743 203.0.113.100 → 203.0.113.110 TCP 66 445 → 54316 [ACK] Seq=643 Ack=1087 Win=65536 Len=0 TSval=916244570 TSecr=3482705891
   34   3.166458 203.0.113.100 → 203.0.113.110 SMB2 150 Tree Connect Response
   35   3.166506 203.0.113.110 → 203.0.113.100 SMB2 232 Ioctl Request FSCTL_DFS_GET_REFERRALS, File: \203.0.113.100\data
   36   3.166676 203.0.113.100 → 203.0.113.110 SMB2 143 Ioctl Response, Error: STATUS_NOT_FOUND
   37   3.166698 203.0.113.110 → 203.0.113.100 SMB2 138 Tree Disconnect Request
   38   3.166769 203.0.113.100 → 203.0.113.110 SMB2 138 Tree Disconnect Response
   39   3.166787 203.0.113.110 → 203.0.113.100 SMB2 182 Tree Connect Request Tree: \\203.0.113.100\data
   40   3.167819 203.0.113.100 → 203.0.113.110 SMB2 150 Tree Connect Response
… 61 more
```

</details>

## Mechanism: samba-ad (attack-us26-b3 G1) — mechanism

### In this trace

_`mechanism.md` has no `## smb-files-benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "smb2", "min": 1, "endpoints": 2},
  {"filter": "smb2.cmd == 8", "min": 3, "claim": "three SMB2 READs of single copied files"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 101 frames (1..20000)
- PASS 'smb2' matches 72 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'smb2.cmd == 8' matches 6 frame(s), expected 3..∞ [claim: three SMB2 READs of single copied files]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode smb-files-benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/smb-files-benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/smb-files-benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab (real Samba AD DC + real impacket/smbclient/ldap client; timing, framing and refusals are real). DCShadow and (partly) winreg are reimplementations because the dataset tool (mimikatz / Windows reg) is Windows-only; the wire markers are reproduced from public sources.
- **Server/client:** victim built from dc-image (Ubuntu 24.04 @sha256:168a88cc, samba 4.19.5 AD DC, realm LAB.TEST, [data] share); generator built from client-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0, smbclient, ldap-utils, krb5-user).
- **Stand-ins:** 203.0.113.100 = the Samba DC (dc.lab.test); 203.0.113.110 = the domain client. RFC 5737 TEST-NET addresses, not IoCs.
- **Command:** `cyberlab run <lab> smb-files-benign`
- **Environment:** `MODE=smb-files-benign`, `PCAP=smb-files-benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/smb-files-benign.pcap host 203.0.113.110` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim smb-files-benign` |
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

Generator output (last 15 lines of [`smb-files-benign.generator.log`](smb-files-benign.generator.log)):

```text
    ..                                  D        0  Sun Dec  6 08:52:24 2026
    reports                             D        0  Sun Dec  6 08:52:24 2026
    passwords.txt                       N       75  Sun Dec  6 08:52:24 2026
    clients.csv                         N       66  Sun Dec  6 08:52:24 2026
    finance-2026.xlsx                   N       72  Sun Dec  6 08:52:24 2026
  
  		3937374564 blocks of size 1024. 1843703148 blocks available
    .                                   D        0  Sun Dec  6 08:52:24 2026
    ..                                  D        0  Sun Dec  6 08:52:24 2026
    report.docx                         N       49  Sun Dec  6 08:52:24 2026
    q4-notes.txt                        N       33  Sun Dec  6 08:52:24 2026
  
  		3937374564 blocks of size 1024. 1843703124 blocks available
  (rc=0)
[gen] mode smb-files-benign complete
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`lab-samba-ad`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> smb-files-benign` with the copy as `<lab-dir>`. It regenerates `out/smb-files-benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
