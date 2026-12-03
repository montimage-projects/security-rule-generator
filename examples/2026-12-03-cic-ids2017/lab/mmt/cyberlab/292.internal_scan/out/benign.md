# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:10Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Page loads from three internal web servers, three refused connections to one closed port, two pings, ARP for 4 addresses; rules 292-294 stay silent.

| | |
|---|---|
| Mission | an internal host scanning every internal client (nmap ARP discovery, SYN and connect scans), and a normal LAN client, for MMT rules 292-294 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-292](https://capec.mitre.org/data/definitions/292.html) |
| Lab | `292.internal_scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:07:59Z |
| Frames | 311 (ether, pcap) |
| Duration | 23.167005 seconds (first packet 2026-12-03 10:07:20.733308 UTC) |
| Size | 30612 bytes |
| SHA-256 | `bbd38d1d4b3d231302823252f7c369116ecb734dcb1f4fbcfc674e3364646719` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `lab-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, built from `lab-image/`). The capture ran in the generator's network namespace: the trace shows the traffic as the generator saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from lab-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>built from lab-image/"]
    n2["Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.100"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.101"]
    n4["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n0 -- "57 frames" --> n2
  n0 -- "54 frames" --> n1
  n0 -- "51 frames" --> n3
  n1 -- "50 frames" --> n0
  n2 -- "49 frames" --> n0
  n3 -- "44 frames" --> n0
  n0 -- "5 frames" --> n4
  n1 -- "1 frame" --> n4
  n0 -.- cap(["capture: tcpdump in the network namespace of service generator"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `5a:f2:db:8a:8f:e0` | `generator` (built from `lab-image/`) | 167 | 143 | Docker, while the lab ran |
| Server | `172.22.0.1` | `d6:61:f4:31:6b:6f` | `victim` (built from `lab-image/`) | 51 | 54 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.100` | `d6:61:f4:31:6b:6f` | — | 49 | 57 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.101` | `d6:61:f4:31:6b:6f` | — | 44 | 51 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 6 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery |
| ATT&CK technique | [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery (attack.mitre.org, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning |
| Attack pattern (CAPEC) | [CAPEC-287](https://capec.mitre.org/data/definitions/287.html) | TCP SYN Scan |
| Attack pattern (CAPEC) | [CAPEC-292](https://capec.mitre.org/data/definitions/292.html) | Host Discovery (capec.mitre.org, fetched 2026-12-03) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap reference guide (host discovery: ARP ping on a local Ethernet network; port scanning: -sS, -sT) and CAPEC-292/287 → real nmap 7.95: -sn of the /24, -sS -T4 --top-ports 100 of every live address, -sT -T4 -p 1-150 of four of them. Departure: the "all internal clients" are one container holding 17 addresses (its own and 16 aliases), so every live address has the same MAC

## What it contains

- **Protocol:** ARP, TCP (any port), on one Ethernet LAN with RFC 1918 addresses (the Docker network)
- **Made for:** mmt-rule-generator (issue #90 CIC-IDS2017 benchmark, blind writer): test_rule.sh --attack/--benign for rules 292 (port scan), 293 (resets from many hosts), 294 (ARP sweep); probe_attrs.sh on tcp.flags tcp.dest_port arp.ar_op arp.ar_sip arp.ar_tip
- **Mission scope:** network and port scanning from one internal host against the hosts of its own LAN, for mmt-security rules (issue #90, CIC-IDS2017 Thursday Infiltration, last stage)
- **Requested:** 2026-12-03: issue #90 Infiltration internal scan rules 292-294 → attack.pcap, benign.pcap

### Exchange

30 of 311 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p3 as Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.100
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.101
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 172.22.0.1
  p0->>p2: [2] 0.604 s ARP ARP Announcement for 172.22.0.2
  p0->>p2: [3] 1.605 s ARP ARP Announcement for 172.22.0.2
  p0->>p2: [4] 7.647 s ARP Who has 172.22.0.1? Tell 172.22.0.2
  p1-->>p0: [5] 7.647 s ARP 172.22.0.1 is at d6:61:f4:31:6b:6f
  p0->>p1: [6] 7.647 s TCP 57062 → 80 [SYN]
  p0->>p1: [9] 7.647 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [11] 7.647 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [17] 7.648 s TCP 57070 → 80 [SYN]
  p0->>p1: [20] 7.648 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [22] 7.648 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [28] 7.648 s TCP 57072 → 80 [SYN]
  p0->>p1: [31] 7.648 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [33] 7.648 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p2: [39] 8.148 s ARP Who has 172.22.0.100? Tell 172.22.0.2
  p1-->>p0: [40] 8.149 s ARP 172.22.0.100 is at d6:61:f4:31:6b:6f
  p0->>p3: [41] 8.149 s TCP 58558 → 80 [SYN]
  p0->>p3: [44] 8.149 s HTTP GET /index.html HTTP/1.1
  p3->>p0: [46] 8.149 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p3: [52] 8.149 s TCP 58570 → 80 [SYN]
  p0->>p3: [55] 8.149 s HTTP GET /index.html HTTP/1.1
  p3->>p0: [57] 8.149 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p3: [61] 8.149 s TCP 58574 → 80 [SYN]
  p0->>p3: [65] 8.149 s HTTP GET /index.html HTTP/1.1
  p3->>p0: [67] 8.149 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p2: [73] 8.650 s ARP Who has 172.22.0.101? Tell 172.22.0.2
  p1-->>p0: [74] 8.650 s ARP 172.22.0.101 is at d6:61:f4:31:6b:6f
  p0->>p4: [75] 8.650 s TCP 48012 → 80 [SYN]
  p0->>p4: [78] 8.650 s HTTP GET /index.html HTTP/1.1
  p4->>p0: [80] 8.650 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 281 more frame(s) not drawn, 207 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"]
  y-axis "frames"
  bar [2, 1, 0, 0, 0, 0, 0, 35, 67, 0, 0, 64, 33, 0, 31, 64, 0, 0, 2, 2, 2, 2, 4, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 240
  "HTTP" : 54
  "ARP" : 9
  "ICMP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:311 bytes:25612
  arp                                    frames:9 bytes:378
  ip                                     frames:302 bytes:25234
    tcp                                  frames:294 bytes:24450
      http                               frames:54 bytes:8190
        data-text-lines                  frames:27 bytes:4617
    icmp                                 frames:8 bytes:784
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.100              49 4279 bytes      57 4525 bytes     106 8804 bytes     8.148519000        15.0185
172.22.0.2           <-> 172.22.0.1                47 4183 bytes      54 4285 bytes     101 8468 bytes     7.647187000        14.5188
172.22.0.2           <-> 172.22.0.101              44 3921 bytes      51 4041 bytes      95 7962 bytes     8.649849000         7.0130
```

Packets (first 40 of 311) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 d6:61:f4:31:6b:6f → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.1
    2   0.604252 5a:f2:db:8a:8f:e0 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.2
    3   1.604912 5a:f2:db:8a:8f:e0 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.2
    4   7.647157 5a:f2:db:8a:8f:e0 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.1? Tell 172.22.0.2
    5   7.647185 d6:61:f4:31:6b:6f → 5a:f2:db:8a:8f:e0 ARP 42 172.22.0.1 is at d6:61:f4:31:6b:6f
    6   7.647187   172.22.0.2 → 172.22.0.1   TCP 74 57062 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809493778 TSecr=0 WS=128
    7   7.647202   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57062 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125830418 TSecr=2809493778 WS=128
    8   7.647216   172.22.0.2 → 172.22.0.1   TCP 66 57062 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
    9   7.647262   172.22.0.2 → 172.22.0.1   HTTP 131 GET /index.html HTTP/1.1 
   10   7.647269   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57062 [ACK] Seq=1 Ack=66 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   11   7.647465   172.22.0.1 → 172.22.0.2   HTTP 171 HTTP/1.1 200 OK  (text/html)
   12   7.647480   172.22.0.2 → 172.22.0.1   TCP 66 57062 → 80 [ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   13   7.647505   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57062 [FIN, ACK] Seq=106 Ack=66 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   14   7.647507   172.22.0.2 → 172.22.0.1   TCP 66 57062 → 80 [FIN, ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   15   7.647524   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57062 [ACK] Seq=107 Ack=67 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   16   7.647532   172.22.0.2 → 172.22.0.1   TCP 66 57062 → 80 [ACK] Seq=67 Ack=107 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   17   7.647625   172.22.0.2 → 172.22.0.1   TCP 74 57070 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809493779 TSecr=0 WS=128
   18   7.647644   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57070 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125830418 TSecr=2809493779 WS=128
   19   7.647654   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   20   7.647687   172.22.0.2 → 172.22.0.1   HTTP 131 GET /index.html HTTP/1.1 
   21   7.647698   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57070 [ACK] Seq=1 Ack=66 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   22   7.647887   172.22.0.1 → 172.22.0.2   HTTP 171 HTTP/1.1 200 OK  (text/html)
   23   7.647897   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   24   7.647913   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [FIN, ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   25   7.647917   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57070 [FIN, ACK] Seq=106 Ack=66 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   26   7.647925   172.22.0.2 → 172.22.0.1   TCP 66 57070 → 80 [ACK] Seq=67 Ack=107 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   27   7.647934   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57070 [ACK] Seq=107 Ack=67 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   28   7.647976   172.22.0.2 → 172.22.0.1   TCP 74 57072 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809493779 TSecr=0 WS=128
   29   7.647992   172.22.0.1 → 172.22.0.2   TCP 74 80 → 57072 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125830418 TSecr=2809493779 WS=128
   30   7.648001   172.22.0.2 → 172.22.0.1   TCP 66 57072 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809493779 TSecr=4125830418
   31   7.648030   172.22.0.2 → 172.22.0.1   HTTP 131 GET /index.html HTTP/1.1 
   32   7.648039   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57072 [ACK] Seq=1 Ack=66 Win=65152 Len=0 TSval=4125830418 TSecr=2809493779
   33   7.648222   172.22.0.1 → 172.22.0.2   HTTP 171 HTTP/1.1 200 OK  (text/html)
   34   7.648234   172.22.0.2 → 172.22.0.1   TCP 66 57072 → 80 [ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493780 TSecr=4125830419
   35   7.648253   172.22.0.2 → 172.22.0.1   TCP 66 57072 → 80 [FIN, ACK] Seq=66 Ack=106 Win=64256 Len=0 TSval=2809493780 TSecr=4125830419
   36   7.648257   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57072 [FIN, ACK] Seq=106 Ack=66 Win=65152 Len=0 TSval=4125830419 TSecr=2809493780
   37   7.648263   172.22.0.2 → 172.22.0.1   TCP 66 57072 → 80 [ACK] Seq=67 Ack=107 Win=64256 Len=0 TSval=2809493780 TSecr=4125830419
   38   7.648265   172.22.0.1 → 172.22.0.2   TCP 66 80 → 57072 [ACK] Seq=107 Ack=67 Win=65152 Len=0 TSval=4125830419 TSecr=2809493780
   39   8.148481 5a:f2:db:8a:8f:e0 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.100? Tell 172.22.0.2
   40   8.148516 d6:61:f4:31:6b:6f → 5a:f2:db:8a:8f:e0 ARP 42 172.22.0.100 is at d6:61:f4:31:6b:6f
… 271 more
```

</details>

## Mechanism: internal host and port scan from a compromised LAN host (nmap)

**Who is who:** the scanner (the compromised host) is the `generator` service, running real nmap 7.95; the internal clients are the `victim` service, one container that holds its own address and 16 aliases of the same /24 and answers on a few service ports for all of them. The capture runs in the scanner's network namespace so it sees the traffic to every address. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Scanner (generator, nmap)
  participant V as Internal clients (victim, 17 addresses)
  loop every address of the /24
    A->>V: ARP who-has x.x.x.N
    V-->>A: ARP reply (17 live addresses)
  end
  loop each live address, top 100 ports
    A->>V: SYN
    V-->>A: SYN-ACK (open) or RST-ACK (closed)
  end
```

On its own LAN nmap first asks ARP for every address of the target range, then probes each live address on many ports. A detector keys on breadth in a short time: many ARP targets from one sender, many destination ports of one host from one source, and resets from many hosts to one host. A normal client ARPs for a few peers, uses a few service ports, and is refused by one or two hosts.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Internal servers (victim)
  loop 3 rounds, 3 servers, 3 page loads
    C->>V: HTTP GET /index.html on 80
  end
  C->>V: 3 connects to closed port 8080 (RST-ACK)
  C->>V: 2 pings to 2 servers
```

Rules 292-294 stay silent.

### References

- [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-292 Host Discovery](https://capec.mitre.org/data/definitions/292.html)
- [nmap host discovery](https://nmap.org/book/man-host-discovery.html), [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20, "claim": "page loads from three servers"},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "arp.opcode == 1", "distinct": "arp.dst.proto_ipv4", "max": 5, "claim": "ARP for the few hosts it talks to"},
  {"filter": "tcp.flags == 0x002", "distinct": "tcp.dstport", "max": 2, "claim": "only ports 80 and 8080"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "distinct": "ip.src", "max": 1, "claim": "RST from one server only"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 311 frames (1..30000)
- PASS 'http.request' matches 27 frame(s), expected 20..∞ [claim: page loads from three servers]
- PASS 'http' matches 54 frame(s), expected 1..∞; 4 distinct source(s), expected >= 2
- PASS 'arp.opcode == 1' matches 6 frame(s) with 4 distinct arp.dst.proto_ipv4 value(s), expected 0..5 [claim: ARP for the few hosts it talks to]
- PASS 'tcp.flags == 0x002' matches 30 frame(s) with 2 distinct tcp.dstport value(s), expected 0..2 [claim: only ports 80 and 8080]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 3 frame(s) with 1 distinct ip.src value(s), expected 0..1 [claim: RST from one server only]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the generator's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — window and threshold rules need a real scanner's pacing
- **Server/client:** alpine:3.20 + nmap 7.95 + python3 + iproute2 (built lab-image) for both the scanner (generator) and the clients (victim: services.py on 22, 80, 135, 139, 445, 3389)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap arp or tcp or udp or icmp` (network of `service:generator`) |
| generator | built from `lab-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | built from `lab-image/Dockerfile` | `sh /lab/clients.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-292-internal-scan-victim:latest` | `sha256:828c639d5452` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-292-internal-scan-generator:latest` | `sha256:8ebdaeb858c6` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign.py`](../benign.py) | `ba1035ed60ba7a76…` | same |
| [`clients.sh`](../clients.sh) | `21f152afbc9ee3f5…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `f0a8aea7fe7fabf2…` | same |
| [`scan.sh`](../scan.sh) | `b22ddf4d4a5a5a6a…` | same |
| [`services.py`](../services.py) | `a57f60a5b818de16…` | same |
| [`lab-image/Dockerfile`](../lab-image/Dockerfile) | `a72978431d825a65…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text

--- 172.22.0.1 ping statistics ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = 0.075/0.135/0.196 ms
PING 172.22.0.100 (172.22.0.100): 56 data bytes
64 bytes from 172.22.0.100: seq=0 ttl=64 time=0.057 ms
64 bytes from 172.22.0.100: seq=1 ttl=64 time=0.108 ms

--- 172.22.0.100 ping statistics ---
2 packets transmitted, 2 packets received, 0% packet loss
round-trip min/avg/max = 0.057/0.082/0.108 ms
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`292.internal_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
