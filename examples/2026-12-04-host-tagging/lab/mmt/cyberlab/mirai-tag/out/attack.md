# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T13:34:17Z; regenerate with: cyberlab doc <lab> attack.pcap -->

The bystander's ordinary logins before and after the attack; from the infected host 26 scanner SYNs to the victim whose sequence number equals the destination address, failed public-table telnet logins followed by admin/admin, then after a quiet gap of at least 5 s one more ordinary login.

| | |
|---|---|
| Mission | a Mirai-infected host that scans, brute-forces and later logs in again, beside a bystander that must stay untagged |
| Standards | [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1046](https://attack.mitre.org/techniques/T1046/) |
| Lab | `mirai-tag` |
| Origin | **lab capture** |
| Created | 2026-12-04T13:34:13Z |
| Frames | 641 (ether, pcap) |
| Duration | 29.764220 seconds (first packet 2026-12-04 13:33:35.383292 UTC) |
| Size | 55469 bytes |
| SHA-256 | `32a9b553d63f4512e7a7e2ba61a8844a90c44ed775a28e1fd8b30022a89a5cd1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `198.51.100.226`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `198.51.100.225`** (lab service `victim`, built from `victim-image/`). Also: **Lab host `bystander` `198.51.100.253`** (lab service `bystander`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 1 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>198.51.100.226<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>198.51.100.225<br/>service victim<br/>built from victim-image/"]
    n2["Lab host #96;bystander#96;<br/>198.51.100.253<br/>service bystander<br/>python:3.12-slim"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n2 -- "180 frames" --> n1
  n1 -- "141 frames" --> n2
  n0 -- "139 frames" --> n1
  n1 -- "97 frames" --> n0
  n0 -- "76 frames" --> n3
  n1 -- "4 frames" --> n3
  n2 -- "4 frames" --> n3
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `198.51.100.226` | `b6:2e:35:94:b6:c1` | `generator` (`python:3.12-slim`) | 215 | 97 | Docker, while the lab ran |
| Victim | `198.51.100.225` | `36:47:e5:3e:7c:11` | `victim` (built from `victim-image/`) | 242 | 319 | Docker, while the lab ran |
| Lab host `bystander` | `198.51.100.253` | `02:33:6d:20:e7:33` | `bystander` (`python:3.12-slim`) | 184 | 141 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 84 | the address itself |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.225` (`victim`), `198.51.100.226` (`generator`), `198.51.100.253` (`bystander`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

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

30 of 641 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>198.51.100.226
  participant p1 as Victim<br/>198.51.100.225
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p3 as Lab host #96;bystander#96;<br/>198.51.100.253
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 198.51.100.225
  p1-->>p2: [2] 0.000 s ARP ARP Announcement for 198.51.100.225
  p0->>p2: [3] 0.691 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [4] 0.785 s ARP ARP Announcement for 198.51.100.253
  p1-->>p2: [5] 1.000 s ARP ARP Announcement for 198.51.100.225
  p1-->>p2: [6] 1.000 s ARP ARP Announcement for 198.51.100.225
  p0->>p2: [7] 1.692 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [8] 1.786 s ARP ARP Announcement for 198.51.100.253
  p0->>p2: [9] 2.692 s ARP ARP Announcement for 198.51.100.226
  p3->>p2: [10] 2.786 s ARP ARP Announcement for 198.51.100.253
  p3->>p2: [11] 2.918 s ARP Who has 198.51.100.225? Tell 198.51.100.253
  p1-->>p3: [12] 2.918 s ARP 198.51.100.225 is at 36:47:e5:3e:7c:11
  p3->>p1: [13] 2.918 s TCP 46710 → 23 [SYN]
  p1-->>p3: [16] 2.919 s TELNET Telnet Data ...
  p3->>p1: [18] 2.919 s TELNET Telnet Data ...
  p3->>p1: [20] 2.919 s TELNET Telnet Data ...
  p3->>p1: [22] 2.919 s TELNET Telnet Data ...
  p3->>p1: [24] 2.919 s TELNET Telnet Data ...
  p1-->>p3: [26] 2.919 s TELNET Telnet Data ...
  p1-->>p3: [28] 2.961 s TELNET Telnet Data ...
  p3->>p1: [30] 2.961 s TELNET Telnet Data ...
  p1-->>p3: [31] 2.961 s TELNET Telnet Data ...
  p1-->>p3: [33] 3.002 s TELNET Telnet Data ...
  p3->>p1: [35] 3.002 s TELNET Telnet Data ...
  p1-->>p3: [36] 3.002 s TELNET Telnet Data ...
  p1-->>p3: [38] 3.043 s TELNET Telnet Data ...
  p3->>p1: [40] 3.043 s TELNET Telnet Data ...
  p1-->>p3: [41] 3.043 s TELNET Telnet Data ...
  p3->>p1: [44] 3.143 s TCP 46710 → 23 [RST, ACK]
  p3->>p1: [45] 3.644 s TCP 46716 → 23 [SYN]
  Note over p0,p1: 611 more frame(s) not drawn, 252 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29"]
  y-axis "frames"
  bar [6, 2, 23, 45, 0, 13, 98, 24, 39, 32, 32, 26, 6, 0, 0, 68, 35, 0, 0, 0, 0, 0, 32, 32, 0, 32, 32, 0, 31, 33]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 332
  "TELNET" : 223
  "ARP" : 86
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:641 bytes:45189
  arp                                    frames:86 bytes:3612
  ip                                     frames:555 bytes:41577
    tcp                                  frames:555 bytes:41577
      telnet                             frames:223 bytes:20233
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.253       <-> 198.51.100.225           140 13 kB         180 12 kB         320 25 kB         2.918347000        26.8459
198.51.100.226       <-> 198.51.100.225            96 7460 bytes     139 8777 bytes     235 16 kB         6.170688000        20.5487
```

Packets (first 40 of 641) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 36:47:e5:3e:7c:11 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    2   0.000025 36:47:e5:3e:7c:11 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    3   0.691265 b6:2e:35:94:b6:c1 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
    4   0.785263 02:33:6d:20:e7:33 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
    5   0.999880 36:47:e5:3e:7c:11 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    6   0.999913 36:47:e5:3e:7c:11 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.225
    7   1.691842 b6:2e:35:94:b6:c1 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
    8   1.785720 02:33:6d:20:e7:33 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
    9   2.692351 b6:2e:35:94:b6:c1 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.226
   10   2.786389 02:33:6d:20:e7:33 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 198.51.100.253
   11   2.918319 02:33:6d:20:e7:33 → ff:ff:ff:ff:ff:ff ARP 42 Who has 198.51.100.225? Tell 198.51.100.253
   12   2.918331 36:47:e5:3e:7c:11 → 02:33:6d:20:e7:33 ARP 42 198.51.100.225 is at 36:47:e5:3e:7c:11
   13   2.918347 198.51.100.253 → 198.51.100.225 TCP 74 46710 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=541758718 TSecr=0 WS=1024
   14   2.918362 198.51.100.225 → 198.51.100.253 TCP 74 23 → 46710 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4133274956 TSecr=541758718 WS=1024
   15   2.918380 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=541758718 TSecr=4133274956
   16   2.918544 198.51.100.225 → 198.51.100.253 TELNET 78 Telnet Data ...
   17   2.918576 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=1 Ack=13 Win=64512 Len=0 TSval=541758719 TSecr=4133274957
   18   2.918616 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   19   2.918628 198.51.100.225 → 198.51.100.253 TCP 66 23 → 46710 [ACK] Seq=13 Ack=4 Win=65536 Len=0 TSval=4133274957 TSecr=541758719
   20   2.918649 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   21   2.918653 198.51.100.225 → 198.51.100.253 TCP 66 23 → 46710 [ACK] Seq=13 Ack=7 Win=65536 Len=0 TSval=4133274957 TSecr=541758719
   22   2.918668 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   23   2.918676 198.51.100.225 → 198.51.100.253 TCP 66 23 → 46710 [ACK] Seq=13 Ack=10 Win=65536 Len=0 TSval=4133274957 TSecr=541758719
   24   2.918685 198.51.100.253 → 198.51.100.225 TELNET 69 Telnet Data ...
   25   2.918687 198.51.100.225 → 198.51.100.253 TCP 66 23 → 46710 [ACK] Seq=13 Ack=13 Win=65536 Len=0 TSval=4133274957 TSecr=541758719
   26   2.919159 198.51.100.225 → 198.51.100.253 TELNET 69 Telnet Data ...
   27   2.960490 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=13 Ack=16 Win=64512 Len=0 TSval=541758761 TSecr=4133274957
   28   2.960507 198.51.100.225 → 198.51.100.253 TELNET 86 Telnet Data ...
   29   2.960518 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=13 Ack=36 Win=64512 Len=0 TSval=541758761 TSecr=4133274999
   30   2.960598 198.51.100.253 → 198.51.100.225 TELNET 73 Telnet Data ...
   31   2.960727 198.51.100.225 → 198.51.100.253 TELNET 73 Telnet Data ...
   32   3.001491 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=20 Ack=43 Win=64512 Len=0 TSval=541758802 TSecr=4133274999
   33   3.001512 198.51.100.225 → 198.51.100.253 TELNET 76 Telnet Data ...
   34   3.001529 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=20 Ack=53 Win=64512 Len=0 TSval=541758802 TSecr=4133275040
   35   3.001633 198.51.100.253 → 198.51.100.225 TELNET 73 Telnet Data ...
   36   3.001842 198.51.100.225 → 198.51.100.253 TELNET 68 Telnet Data ...
   37   3.042504 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=27 Ack=55 Win=64512 Len=0 TSval=541758843 TSecr=4133275040
   38   3.042530 198.51.100.225 → 198.51.100.253 TELNET 380 Telnet Data ...
   39   3.042552 198.51.100.253 → 198.51.100.225 TCP 66 46710 → 23 [ACK] Seq=27 Ack=369 Win=64512 Len=0 TSval=541758843 TSecr=4133275081
   40   3.042772 198.51.100.253 → 198.51.100.225 TELNET 72 Telnet Data ...
… 601 more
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
  participant I as Infected host (generator)
  participant U as Unheld lab addresses
  participant V as Victim (telnetd)
  B->>V: ordinary login before the scan
  loop 24 unheld targets
    I->>U: ARP who-has
  end
  loop 26 victim probes
    I->>V: SYN seq = victim IPv4 integer
  end
  loop admin/password, admin/12345
    I->>V: telnet login guess
    V-->>I: Login incorrect
  end
  I->>V: admin/admin
  V-->>I: shell prompt
  B->>V: ordinary logins continue
  Note over I: quiet gap of at least 5 s
  I->>V: ordinary admin login
```

The attack trace holds the documented scanner fingerprint, the failed public-table logins and the successful one, then a later ordinary login from the same host, while the bystander logs in before and after the attack. It is a real lab capture of a safe reimplementation, not a malware execution.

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
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "relation": "tcp.seq_raw == ip.dst", "min": 26, "claim": "Mirai scanner.c: 26 scanner SYNs whose sequence number equals the destination address"},
  {"filter": "ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 2323", "min": 2, "max": 4, "claim": "about one in ten scanner SYNs goes to TCP/2323"},
  {"filter": "tcp.payload contains \"Login incorrect\"", "min": 2, "claim": "failed public-table logins"},
  {"filter": "tcp.payload contains \"Welcome to Alpine!\"", "after": "tcp.payload contains \"Login incorrect\"", "min": 1, "claim": "a successful login follows the failed attempts"},
  {"filter": "ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23", "before_filter": "ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 2323", "min": 1, "claim": "the bystander logs in before the scan"},
  {"filter": "ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23", "after": "tcp.payload contains \"Login incorrect\"", "min": 1, "claim": "the bystander logs in after the brute force"},
  {"filter": "ip.src == 198.51.100.253 && tcp.payload contains \"Login incorrect\"", "max": 0, "claim": "the bystander never fails a login"},
  {"filter": "ip.dst == 198.51.100.253 && tcp.payload contains \"Login incorrect\"", "max": 0, "claim": "the bystander is never told a login failed"},
  {"filter": "ip.addr == 198.51.100.226 && ip.addr == 198.51.100.253", "max": 0, "claim": "the infected host and the bystander never exchange a packet"},
  {"filter": "ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23", "after_filter": "tcp.payload contains \"Login incorrect\"", "after_min": 5, "min": 1, "claim": "after the last failed login and a quiet gap of at least 5 s the infected host logs in again"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 641 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 26 frame(s), expected 26..∞ [claim: Mirai scanner.c: 26 scanner SYNs whose sequence number equals the destination address]
- PASS 'ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 2323' matches 3 frame(s), expected 2..4 [claim: about one in ten scanner SYNs goes to TCP/2323]
- PASS 'tcp.payload contains "Login incorrect"' matches 2 frame(s), expected 2..∞ [claim: failed public-table logins]
- PASS 'tcp.payload contains "Welcome to Alpine!"' matches 9 frame(s), expected 1..∞; counted only after a frame matching 'tcp.payload contains "Login incorrect"' [claim: a successful login follows the failed attempts]
- PASS 'ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23' matches 2 frame(s), expected 1..∞; counted only before the first frame matching 'ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 2323' [claim: the bystander logs in before the scan]
- PASS 'ip.src == 198.51.100.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23' matches 6 frame(s), expected 1..∞; counted only after a frame matching 'tcp.payload contains "Login incorrect"' [claim: the bystander logs in after the brute force]
- PASS 'ip.src == 198.51.100.253 && tcp.payload contains "Login incorrect"' matches 0 frame(s), expected 0..0 [claim: the bystander never fails a login]
- PASS 'ip.dst == 198.51.100.253 && tcp.payload contains "Login incorrect"' matches 0 frame(s), expected 0..0 [claim: the bystander is never told a login failed]
- PASS 'ip.addr == 198.51.100.226 && ip.addr == 198.51.100.253' matches 0 frame(s), expected 0..0 [claim: the infected host and the bystander never exchange a packet]
- PASS 'ip.src == 198.51.100.226 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 23' matches 2 frame(s), expected 1..∞; counted only after the last frame matching 'tcp.payload contains "Login incorrect"', 5.0..∞ s later [claim: after the last failed login and a quiet gap of at least 5 s the infected host logs in again]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 12 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — timing, ARP and real telnet server responses are needed; the scanner behaviour is a reimplementation of the cited source rather than the bot itself
- **Server/client:** BusyBox telnetd on pinned Alpine 3.20 (victim); Python 3.12 standard-library client and raw-IP probe generator (infected host and bystander)
- **Stand-ins:** the 198.51.100.224/27 TEST-NET subnet stands for the arbitrary public Internet range Mirai would scan; the bystander sits at 198.51.100.253, outside the 24 unheld addresses the scan probes
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| bystander | `python:3.12-slim` | `sh -c for i in 1 2 3 4 5; do python /lab/mirai_reimpl.py victim benign; sleep 3; done` |
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap arp or tcp port 23 or tcp port 2323` (network of `service:victim`) |
| generator | `python:3.12-slim` | `sh /lab/host_run.sh attack` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| `cyberlab-mirai-tag-victim:latest` | `sha256:b43e2ec2926a` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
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

Generator output (last 6 lines of [`attack.generator.log`](attack.generator.log)):

```text
scan: sent 50 documented Mirai-style SYN attempts inside 198.51.100.224/27; 26 victim probes carry the visible 23/2323 split
login failed admin
login failed admin
login ok admin
bruteforce: 2 failed before 1 success
benign: 2 ordinary telnet login(s)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mirai-tag`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
