# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T13:35:00Z; regenerate with: cyberlab doc <lab> benign.pcap -->

The same two hosts with ordinary admin telnet logins and the same gap, no scan, no failed login.

| | |
|---|---|
| Mission | a Mirai-infected host that scans, brute-forces and later logs in again, beside a bystander that must stay untagged |
| Standards | [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1046](https://attack.mitre.org/techniques/T1046/) |
| Lab | `mirai-tag` |
| Origin | **lab capture** |
| Created | 2026-12-04T13:34:55Z |
| Frames | 326 (ether, pcap) |
| Duration | 18.216721 seconds (first packet 2026-12-04 13:34:21.604057 UTC) |
| Size | 30640 bytes |
| SHA-256 | `4811360b724db185c772fc7983b9fa0f00a5743d0ccd1b99c6fd53b5e8a2ec5a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.226`** (lab service `generator`, `python:3.12-slim`) talks to **Server `198.51.100.225`** (lab service `victim`, built from `victim-image/`). Also: **Lab host `bystander` `198.51.100.253`** (lab service `bystander`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.226<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>198.51.100.225<br/>service victim<br/>built from victim-image/"]
    n2["Lab host #96;bystander#96;<br/>198.51.100.253<br/>service bystander<br/>python:3.12-slim"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n2 -- "102 frames" --> n1
  n1 -- "82 frames" --> n2
  n0 -- "72 frames" --> n1
  n1 -- "58 frames" --> n0
  n1 -- "4 frames" --> n3
  n0 -- "4 frames" --> n3
  n2 -- "4 frames" --> n3
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.226` | `d2:b8:bc:65:6a:07` | `generator` (`python:3.12-slim`) | 76 | 58 | Docker, while the lab ran |
| Server | `198.51.100.225` | `ea:3f:b2:b8:58:45` | `victim` (built from `victim-image/`) | 144 | 174 | Docker, while the lab ran |
| Lab host `bystander` | `198.51.100.253` | `3e:2a:14:28:d8:21` | `bystander` (`python:3.12-slim`) | 106 | 82 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 12 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.225` (`victim`), `198.51.100.226` (`generator`), `198.51.100.253` (`bystander`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| Weakness (CWE) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | Improper Restriction of Excessive Authentication Attempts (chosen by description) |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (chosen by description) |
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing (chosen by description) |
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (chosen by description) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** a copy of the cyberlab `mirai-telnet` lab whose unchanged `mirai_reimpl.py` reimplements only the wire behaviour jgamblin/Mirai-Source-Code `mirai/bot/scanner.c` documents (SYNs to 23 with every tenth to 2323, `tcph->seq = iph->daddr`, the public credential table); `host_run.sh` chains its modes on one host (scan, brute force, a quiet tail, an ordinary login), and a bystander runs its benign mode in a loop; it never builds or runs Mirai's bot, loader, killer or C2

## What it contains

- **Protocol:** Telnet over TCP 23; scanner probes over TCP 23 and 2323; ARP on the lab network
- **Made for:** `montimage-projects/security-rule-generator` #96 host-tagging rules: MMT `examples/2026-12-04-host-tagging/mmt-rules/302.ip_tag_mirai_scan.xml` and Suricata sids 1095001-1095003, where a scanner-SYN detector tags the scanning host by IP and a follow-up rule alerts on the host's later packets until the tag expires
- **Mission scope:** Mirai scanner SYNs, telnet password guessing and a later ordinary login from one infected lab host, against a lab telnet server, while a second lab host logs in normally for the whole run; for security-rule-generator's host-tagging rules (#96)
- **Requested:** 2026-12-04: attack and benign traces for security-rule-generator #96, copied from mirai-telnet (montimage-projects/cyberlab#38)

### Exchange

30 of 326 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.226
  participant p1 as Server<br/>198.51.100.225
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p3 as Lab host #96;bystander#96;<br/>198.51.100.253
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 198.51.100.225
  p1-->>p2: [2] 0.000 s ARP ARP Announcement for 198.51.100.225
  p0->>p2: [3] 0.680 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [4] 0.762 s ARP ARP Announcement for 198.51.100.253
  p1-->>p2: [5] 1.001 s ARP ARP Announcement for 198.51.100.225
  p1-->>p2: [6] 1.001 s ARP ARP Announcement for 198.51.100.225
  p0->>p2: [7] 1.682 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [8] 1.763 s ARP ARP Announcement for 198.51.100.253
  p0->>p2: [9] 2.682 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [10] 2.763 s ARP ARP Announcement for 198.51.100.253
  p3->>p2: [11] 2.884 s ARP Who has 198.51.100.225? Tell 198.51.100.253
  p1-->>p3: [12] 2.884 s ARP 198.51.100.225 is at ea:3f:b2:b8:58:45
  p3->>p1: [13] 2.884 s TCP 40728 → 23 [SYN]
  p1-->>p3: [16] 2.884 s TELNET Telnet Data ...
  p3->>p1: [18] 2.884 s TELNET Telnet Data ...
  p3->>p1: [20] 2.884 s TELNET Telnet Data ...
  p3->>p1: [22] 2.884 s TELNET Telnet Data ...
  p3->>p1: [24] 2.884 s TELNET Telnet Data ...
  p1-->>p3: [26] 2.884 s TELNET Telnet Data ...
  p1-->>p3: [28] 2.925 s TELNET Telnet Data ...
  p3->>p1: [30] 2.925 s TELNET Telnet Data ...
  p1-->>p3: [31] 2.925 s TELNET Telnet Data ...
  p1-->>p3: [33] 2.966 s TELNET Telnet Data ...
  p3->>p1: [35] 2.966 s TELNET Telnet Data ...
  p1-->>p3: [36] 2.967 s TELNET Telnet Data ...
  p1-->>p3: [38] 3.007 s TELNET Telnet Data ...
  p3->>p1: [40] 3.007 s TELNET Telnet Data ...
  p1-->>p3: [41] 3.008 s TELNET Telnet Data ...
  p3->>p1: [44] 3.108 s TCP 40728 → 23 [RST, ACK]
  p3->>p1: [45] 3.608 s TCP 40736 → 23 [SYN]
  Note over p0,p1: 296 more frame(s) not drawn, 144 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [4, 4, 28, 40, 0, 33, 33, 0, 0, 30, 26, 0, 0, 0, 0, 14, 49, 45, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 164
  "TELNET" : 148
  "ARP" : 14
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:326 bytes:25400
  arp                                    frames:14 bytes:588
  ip                                     frames:312 bytes:24812
    tcp                                  frames:312 bytes:24812
      telnet                             frames:148 bytes:13828
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.253       <-> 198.51.100.225            81 7638 bytes     102 6972 bytes     183 14 kB         2.883624000        14.0378
198.51.100.226       <-> 198.51.100.225            57 5290 bytes      72 4912 bytes     129 10 kB         5.788782000        12.4279
```

Packets (first 40 of 326) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 ea:3f:b2:b8:58:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    2   0.000027 ea:3f:b2:b8:58:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    3   0.680373 d2:b8:bc:65:6a:07 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
    4   0.761893 3e:2a:14:28:d8:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
    5   1.000774 ea:3f:b2:b8:58:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    6   1.000815 ea:3f:b2:b8:58:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    7   1.681600 d2:b8:bc:65:6a:07 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
    8   1.762819 3e:2a:14:28:d8:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
    9   2.681563 d2:b8:bc:65:6a:07 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
   10   2.762978 3e:2a:14:28:d8:21 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
   11   2.883594 3e:2a:14:28:d8:21 → ff:ff:ff:ff:ff:ff ARP 42 Who has 198.51.100.225? Tell 198.51.100.253
   12   2.883605 ea:3f:b2:b8:58:45 → 3e:2a:14:28:d8:21 ARP 42 198.51.100.225 is at ea:3f:b2:b8:58:45
   13   2.883624 198.51.100.253 → 198.51.100.225 TCP 74 40728 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3743591445 TSecr=0 WS=1024
   14   2.883638 198.51.100.225 → 198.51.100.253 TCP 74 23 → 40728 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=880877738 TSecr=3743591445 WS=1024
   15   2.883648 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3743591445 TSecr=880877738
   16   2.883788 198.51.100.225 → 198.51.100.253 TELNET 78 Telnet Data ...
   17   2.883821 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=1 Ack=13 Win=64512 Len=0 TSval=3743591445 TSecr=880877738
   18   2.883881 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   19   2.883897 198.51.100.225 → 198.51.100.253 TCP 66 23 → 40728 [ACK] Seq=13 Ack=4 Win=65536 Len=0 TSval=880877738 TSecr=3743591445
   20   2.883912 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   21   2.883925 198.51.100.225 → 198.51.100.253 TCP 66 23 → 40728 [ACK] Seq=13 Ack=7 Win=65536 Len=0 TSval=880877738 TSecr=3743591445
   22   2.883947 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   23   2.883961 198.51.100.225 → 198.51.100.253 TCP 66 23 → 40728 [ACK] Seq=13 Ack=10 Win=65536 Len=0 TSval=880877738 TSecr=3743591445
   24   2.883992 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   25   2.884001 198.51.100.225 → 198.51.100.253 TCP 66 23 → 40728 [ACK] Seq=13 Ack=13 Win=65536 Len=0 TSval=880877738 TSecr=3743591445
   26   2.884051 198.51.100.225 → 198.51.100.253 TELNET 69 Telnet Data ...
   27   2.925182 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=13 Ack=16 Win=64512 Len=0 TSval=3743591487 TSecr=880877738
   28   2.925195 198.51.100.225 → 198.51.100.253 TELNET 86 Telnet Data ...
   29   2.925207 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=13 Ack=36 Win=64512 Len=0 TSval=3743591487 TSecr=880877780
   30   2.925296 198.51.100.253 → 198.51.100.225 TELNET 73 Telnet Data ...
   31   2.925388 198.51.100.225 → 198.51.100.253 TELNET 73 Telnet Data ...
   32   2.966205 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=20 Ack=43 Win=64512 Len=0 TSval=3743591528 TSecr=880877780
   33   2.966219 198.51.100.225 → 198.51.100.253 TELNET 76 Telnet Data ...
   34   2.966234 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=20 Ack=53 Win=64512 Len=0 TSval=3743591528 TSecr=880877821
   35   2.966348 198.51.100.253 → 198.51.100.225 TELNET 73 Telnet Data ...
   36   2.966513 198.51.100.225 → 198.51.100.253 TELNET 68 Telnet Data ...
   37   3.007212 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=27 Ack=55 Win=64512 Len=0 TSval=3743591569 TSecr=880877821
   38   3.007229 198.51.100.225 → 198.51.100.253 TELNET 380 Telnet Data ...
   39   3.007240 198.51.100.253 → 198.51.100.225 TCP 66 40728 → 23 [ACK] Seq=27 Ack=369 Win=64512 Len=0 TSval=3743591569 TSecr=880877862
   40   3.007463 198.51.100.253 → 198.51.100.225 TELNET 72 Telnet Data ...
… 286 more
```

</details>

## Mechanism: a Mirai-infected host scans, brute-forces and logs in again; a bystander logs in throughout (reimplemented)

**Who is who:** the infected host is the lab's `generator` service at `198.51.100.226`, which runs a Python reimplementation of the scanner and login client; the victim is the lab's `victim` service at `198.51.100.225`, BusyBox telnetd with the throwaway lab-only account `admin:admin`; the bystander is the lab's `bystander` service at `198.51.100.253`, an ordinary telnet user of the same server. The traffic comes from a reimplementation of the documented behaviour, not from Mirai's bot.

```mermaid
sequenceDiagram
  participant B as Bystander
  participant I as Infected host (generator)
  participant V as Victim (telnetd)
  B->>V: ordinary admin login, repeated for the whole run
  Note over I: attack only
  I->>V: scanner SYNs, seq = victim IPv4 integer
  loop credential table attempts
    I->>V: telnet username and password guess
    V-->>I: login incorrect
  end
  I->>V: admin/admin
  Note over I: quiet gap, both modes
  I->>V: one more ordinary login
```

How it works: the public Mirai scanner sends TCP SYNs mainly to port 23, about every tenth to 2323, and writes the destination address into the SYN sequence number; a device that sends them is already infected. After a telnet service answers, the brute-forcer tries entries from a public default-credential table. An IDS that sees the scan can tag the scanning host and keep flagging what it sends next.

What a detector keys on: SYNs whose raw sequence number equals the destination IPv4 address (the infected host is their source). A host-tagging rule then flags the later packets from and to that host — the brute force and the later login — and must leave the bystander's logins alone.

How this lab produces it: a copy of the cyberlab `mirai-telnet` lab. `mirai_reimpl.py` is unchanged; `host_run.sh` runs its modes one after another on the infected host (attack: `scan`, `bruteforce`, `TAIL_SECONDS` of quiet, `benign`; benign: `benign`, the same quiet, `benign`), and the bystander loops the `benign` mode. The scan sends only inside the RFC 5737 TEST-NET subnet; the bystander's address is outside the 24 unheld addresses it probes, so the infected host and the bystander never exchange a packet.

### In this trace

```mermaid
sequenceDiagram
  participant B as Bystander
  participant I as Same host (generator)
  participant V as Victim (telnetd)
  B->>V: ordinary logins for the whole run
  I->>V: ordinary admin logins
  Note over I: same quiet gap
  I->>V: ordinary admin logins
```

The benign twin has the same two hosts and the same gap with ordinary logins only: no scanner SYN, no failed login.

### References

- [jgamblin/Mirai-Source-Code `mirai/bot/scanner.c`](https://github.com/jgamblin/Mirai-Source-Code/blob/master/mirai/bot/scanner.c) — public mirror documenting the scanner's ports, sequence-number assignment, login loop and credential table; read as data, never executed
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — weakness behind unrestricted password guessing
- [CAPEC-49: Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — brute-force behaviour pattern
- [MITRE ATT&CK T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — technique for guessing credentials
- [MITRE ATT&CK T1046: Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scanner's search for telnet services
- [RFC 854: Telnet Protocol Specification](https://www.rfc-editor.org/rfc/rfc854.html) — telnet protocol used by the victim and clients

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 23 && tcp.len > 0", "min": 4, "endpoints": 2, "claim": "ordinary telnet logins in both directions"},
  {"filter": "ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23", "min": 2, "claim": "the same host logs in in the benign twin"},
  {"filter": "ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23", "min": 2, "claim": "the bystander logs in in the benign twin"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "relation": "tcp.seq_raw == ip.dst", "max": 0, "claim": "no scanner SYN"},
  {"filter": "tcp.payload contains \"Login incorrect\"", "max": 0, "claim": "no failed login"},
  {"filter": "tcp.dstport == 2323", "max": 0, "claim": "no scan port variety"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 326 frames (1..10000)
- PASS 'tcp.port == 23 && tcp.len > 0' matches 148 frame(s), expected 4..∞; 3 distinct source(s), expected >= 2 [claim: ordinary telnet logins in both directions]
- PASS 'ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23' matches 4 frame(s), expected 2..∞ [claim: the same host logs in in the benign twin]
- PASS 'ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23' matches 6 frame(s), expected 2..∞ [claim: the bystander logs in in the benign twin]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 0 frame(s), expected 0..0 [claim: no scanner SYN]
- PASS 'tcp.payload contains "Login incorrect"' matches 0 frame(s), expected 0..0 [claim: no failed login]
- PASS 'tcp.dstport == 2323' matches 0 frame(s), expected 0..0 [claim: no scan port variety]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — timing, ARP and real telnet server responses are needed; the scanner behaviour is a reimplementation of the cited source rather than the bot itself
- **Server/client:** BusyBox telnetd on pinned Alpine 3.20 (victim); Python 3.12 standard-library client and raw-IP probe generator (infected host and bystander)
- **Stand-ins:** the 198.51.100.224/27 TEST-NET subnet stands for the arbitrary public Internet range Mirai would scan; the bystander sits at 198.51.100.253, outside the 24 unheld addresses the scan probes
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| bystander | `python:3.12-slim` | `sh -c for i in 1 2 3 4 5; do python /lab/mirai_reimpl.py victim benign; sleep 3; done` |
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap arp or tcp port 23 or tcp port 2323` (network of `service:victim`) |
| generator | `python:3.12-slim` | `sh /lab/host_run.sh benign` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| `cyberlab-mirai-tag-victim:latest` | `sha256:ecf1f3ecc577` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:2dfcb122f1c2` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.10.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `dfd1d68b44f81a08…` | same |
| [`host_run.sh`](../host_run.sh) | `342197aff07d8509…` | same |
| [`mirai_reimpl.py`](../mirai_reimpl.py) | `62ab7ef2cc13e106…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `e7f9c9c373df8b04…` | same |

Generator output (last 2 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign: 2 ordinary telnet login(s)
benign: 2 ordinary telnet login(s)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mirai-tag`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
