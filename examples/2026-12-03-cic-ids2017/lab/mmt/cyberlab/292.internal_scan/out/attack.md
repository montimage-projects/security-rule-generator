# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:10:10Z; regenerate with: cyberlab doc <lab> attack.pcap -->

538 ARP requests for the 256 addresses of the /24 within ~2 s, SYN probes to 227 distinct ports across 17 live addresses (top 100 per host), resets from every scanned address; rule 292: 20 distinct ports per host pair in 5 s, fires (once per host); rule 293: 10 refusing hosts per receiver in 10 s, fires; rule 294: 30 ARP targets per sender in 5 s, fires.

| | |
|---|---|
| Mission | an internal host scanning every internal client (nmap ARP discovery, SYN and connect scans), and a normal LAN client, for MMT rules 292-294 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-292](https://capec.mitre.org/data/definitions/292.html) |
| Lab | `292.internal_scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:07:13Z |
| Frames | 5331 (ether, pcap) |
| Duration | 9.785002 seconds (first packet 2026-12-03 10:06:48.726453 UTC) |
| Size | 385942 bytes |
| SHA-256 | `040c6976331794db6fda6a15774a66d988f3b621800ac1adf1f7065b9a361b66` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `lab-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `lab-image/`). The capture ran in the generator's network namespace: the trace shows the traffic as the generator saw it. 17 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from lab-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from lab-image/"]
    n2["Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.100"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.101"]
    n5["Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.102"]
    others["13 other address(es)"]
  end
  n0 -- "1378 frames" --> others
  others -- "1300 frames" --> n0
  n0 -- "537 frames" --> n3
  n2 -- "309 frames" --> n0
  n0 -- "264 frames" --> n2
  n0 -- "264 frames" --> n4
  n0 -- "264 frames" --> n5
  n0 -- "264 frames" --> n1
  n4 -- "250 frames" --> n0
  n5 -- "250 frames" --> n0
  n1 -- "250 frames" --> n0
  n2 -- "1 frame" --> n3
  n0 -.- cap(["capture: tcpdump in the network namespace of service generator"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `a2:35:26:b7:2a:45` | `generator` (built from `lab-image/`) | 2971 | 2359 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `3e:af:9c:8d:98:fd` | `victim` (built from `lab-image/`) | 250 | 264 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.100` | `3e:af:9c:8d:98:fd` | — | 310 | 264 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 538 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.101` | `3e:af:9c:8d:98:fd` | — | 250 | 264 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.102` | `3e:af:9c:8d:98:fd` | — | 250 | 264 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.103` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.104` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.105` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.106` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.107` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.22.0.108` | `3e:af:9c:8d:98:fd` | — | 100 | 106 | Docker, while the lab ran |
| … | 7 more address(es) | | | 700 | 742 | |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 5331 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Other (no lab container had it: spoofed or outside the lab)<br/>172.22.0.100
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  p1->>p2: [1] 0.000 s ARP ARP Announcement for 172.22.0.1
  p0->>p2: [2] 0.649 s ARP ARP Announcement for 172.22.0.2
  p0->>p2: [3] 1.648 s ARP ARP Announcement for 172.22.0.2
  p0->>p2: [4] 7.714 s ARP Who has 172.22.0.1? Tell 172.22.0.2
  p1->>p0: [5] 7.714 s ARP 172.22.0.1 is at 3e:af:9c:8d:98:fd
  p0->>p2: [6] 7.714 s ARP Who has 172.22.0.3? Tell 172.22.0.2
  p0->>p2: [7] 7.714 s ARP Who has 172.22.0.4? Tell 172.22.0.2
  p0->>p2: [8] 7.714 s ARP Who has 172.22.0.5? Tell 172.22.0.2
  p0->>p2: [9] 7.714 s ARP Who has 172.22.0.6? Tell 172.22.0.2
  p0->>p2: [10] 7.714 s ARP Who has 172.22.0.7? Tell 172.22.0.2
  p0->>p2: [11] 7.714 s ARP Who has 172.22.0.8? Tell 172.22.0.2
  p0->>p2: [12] 7.714 s ARP Who has 172.22.0.9? Tell 172.22.0.2
  p0->>p2: [13] 7.714 s ARP Who has 172.22.0.10? Tell 172.22.0.2
  p0->>p2: [14] 7.714 s ARP Who has 172.22.0.11? Tell 172.22.0.2
  p0->>p2: [15] 7.717 s ARP Who has 172.22.0.14? Tell 172.22.0.2
  p0->>p2: [16] 7.717 s ARP Who has 172.22.0.15? Tell 172.22.0.2
  p0->>p2: [17] 7.814 s ARP Who has 172.22.0.18? Tell 172.22.0.2
  p0->>p2: [18] 7.814 s ARP Who has 172.22.0.19? Tell 172.22.0.2
  p0->>p2: [19] 7.814 s ARP Who has 172.22.0.20? Tell 172.22.0.2
  p0->>p2: [20] 7.814 s ARP Who has 172.22.0.21? Tell 172.22.0.2
  p0->>p2: [21] 7.814 s ARP Who has 172.22.0.22? Tell 172.22.0.2
  p0->>p2: [22] 7.814 s ARP Who has 172.22.0.23? Tell 172.22.0.2
  p0->>p2: [23] 7.814 s ARP Who has 172.22.0.24? Tell 172.22.0.2
  p0->>p2: [24] 7.814 s ARP Who has 172.22.0.25? Tell 172.22.0.2
  p0->>p2: [25] 7.814 s ARP Who has 172.22.0.26? Tell 172.22.0.2
  p0->>p2: [26] 7.817 s ARP Who has 172.22.0.29? Tell 172.22.0.2
  p0->>p2: [27] 7.819 s ARP Who has 172.22.0.32? Tell 172.22.0.2
  p0->>p2: [28] 7.915 s ARP Who has 172.22.0.35? Tell 172.22.0.2
  p0->>p2: [29] 7.915 s ARP Who has 172.22.0.36? Tell 172.22.0.2
  p0->>p2: [30] 7.915 s ARP Who has 172.22.0.37? Tell 172.22.0.2
  Note over p0,p1: 5301 more frame(s) not drawn, 134 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5"]
  y-axis "frames"
  bar [1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 35, 239, 24, 220, 4810]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 4734
  "ARP" : 597
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:5331 bytes:300622
  arp                                    frames:597 bytes:25074
  ip                                     frames:4734 bytes:275548
    tcp                                  frames:4734 bytes:275548
```

IPv4 conversations (17, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.100             250 13 kB         264 17 kB         514 31 kB         9.616100000         0.1686
172.22.0.2           <-> 172.22.0.101             250 13 kB         264 17 kB         514 31 kB         9.616166000         0.1686
172.22.0.2           <-> 172.22.0.102             250 13 kB         264 17 kB         514 31 kB         9.616201000         0.1688
172.22.0.2           <-> 172.22.0.1               250 13 kB         264 17 kB         514 31 kB         9.616617000         0.1684
172.22.0.2           <-> 172.22.0.103             100 5424 bytes     106 6124 bytes     206 11 kB         9.616230000         0.0195
172.22.0.2           <-> 172.22.0.104             100 5424 bytes     106 6124 bytes     206 11 kB         9.616261000         0.0195
172.22.0.2           <-> 172.22.0.105             100 5424 bytes     106 6124 bytes     206 11 kB         9.616290000         0.0192
172.22.0.2           <-> 172.22.0.106             100 5424 bytes     106 6124 bytes     206 11 kB         9.616318000         0.0194
172.22.0.2           <-> 172.22.0.107             100 5424 bytes     106 6124 bytes     206 11 kB         9.616347000         0.0194
172.22.0.2           <-> 172.22.0.108             100 5424 bytes     106 6124 bytes     206 11 kB         9.616374000         0.0194
172.22.0.2           <-> 172.22.0.109             100 5424 bytes     106 6124 bytes     206 11 kB         9.616402000         0.0194
172.22.0.2           <-> 172.22.0.112             100 5424 bytes     106 6124 bytes     206 11 kB         9.616496000         0.0193
172.22.0.2           <-> 172.22.0.113             100 5424 bytes     106 6124 bytes     206 11 kB         9.616526000         0.0193
172.22.0.2           <-> 172.22.0.114             100 5424 bytes     106 6124 bytes     206 11 kB         9.616558000         0.0192
172.22.0.2           <-> 172.22.0.115             100 5424 bytes     106 6124 bytes     206 11 kB         9.616588000         0.0192
172.22.0.2           <-> 172.22.0.110             100 5424 bytes     106 6124 bytes     206 11 kB         9.616837000         0.0190
172.22.0.2           <-> 172.22.0.111             100 5424 bytes     106 6124 bytes     206 11 kB         9.616868000         0.0190
```

Packets (first 40 of 5331) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 3e:af:9c:8d:98:fd → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.1
    2   0.648878 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.2
    3   1.648278 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.22.0.2
    4   7.714111 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.1? Tell 172.22.0.2
    5   7.714199 3e:af:9c:8d:98:fd → a2:35:26:b7:2a:45 ARP 42 172.22.0.1 is at 3e:af:9c:8d:98:fd
    6   7.714214 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.3? Tell 172.22.0.2
    7   7.714230 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.4? Tell 172.22.0.2
    8   7.714242 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.5? Tell 172.22.0.2
    9   7.714254 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.6? Tell 172.22.0.2
   10   7.714267 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.7? Tell 172.22.0.2
   11   7.714289 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.8? Tell 172.22.0.2
   12   7.714301 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.9? Tell 172.22.0.2
   13   7.714319 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.10? Tell 172.22.0.2
   14   7.714332 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.11? Tell 172.22.0.2
   15   7.716668 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.14? Tell 172.22.0.2
   16   7.716724 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.15? Tell 172.22.0.2
   17   7.814401 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.18? Tell 172.22.0.2
   18   7.814418 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.19? Tell 172.22.0.2
   19   7.814422 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.20? Tell 172.22.0.2
   20   7.814424 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.21? Tell 172.22.0.2
   21   7.814428 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.22? Tell 172.22.0.2
   22   7.814431 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.23? Tell 172.22.0.2
   23   7.814434 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.24? Tell 172.22.0.2
   24   7.814437 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.25? Tell 172.22.0.2
   25   7.814440 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.26? Tell 172.22.0.2
   26   7.816757 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.29? Tell 172.22.0.2
   27   7.818868 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.32? Tell 172.22.0.2
   28   7.914586 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.35? Tell 172.22.0.2
   29   7.914600 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.36? Tell 172.22.0.2
   30   7.914604 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.37? Tell 172.22.0.2
   31   7.914607 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.38? Tell 172.22.0.2
   32   7.914610 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.39? Tell 172.22.0.2
   33   7.914614 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.40? Tell 172.22.0.2
   34   7.914618 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.41? Tell 172.22.0.2
   35   7.914621 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.42? Tell 172.22.0.2
   36   7.914624 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.43? Tell 172.22.0.2
   37   7.916833 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.46? Tell 172.22.0.2
   38   7.918981 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.49? Tell 172.22.0.2
   39   8.014658 a2:35:26:b7:2a:45 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.22.0.1? Tell 172.22.0.2
   40   8.014674 3e:af:9c:8d:98:fd → a2:35:26:b7:2a:45 ARP 42 172.22.0.1 is at 3e:af:9c:8d:98:fd
… 5291 more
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
  participant A as Scanner (generator)
  participant V as Internal clients (victim)
  A->>V: nmap -sn /24: 538 ARP requests for 256 addresses in ~2 s
  A->>V: nmap -sS --top-ports 100 of 17 addresses: 100 SYNs each
  V-->>A: RST-ACK from all 17 (closed ports), SYN-ACK on 22/80/135/139/445/3389
  A->>V: nmap -sT -p 1-150 of 4 addresses (full connects)
```

Rules 292 (once per scanned host), 293 and 294 fire.

### References

- [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-292 Host Discovery](https://capec.mitre.org/data/definitions/292.html)
- [nmap host discovery](https://nmap.org/book/man-host-discovery.html), [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "arp.opcode == 1", "distinct": "arp.dst.proto_ipv4", "min": 200, "claim": "ARP requests to (almost) every address of the /24"},
  {"filter": "arp.opcode == 1", "window": 5, "min": 100, "claim": "ARP sweep: 100+ requests within 5 s"},
  {"filter": "tcp.flags == 0x002", "distinct": "ip.dst", "min": 15, "claim": "SYN probes to 15+ live hosts"},
  {"filter": "tcp.flags == 0x002", "distinct": "tcp.dstport", "min": 100, "claim": "100+ distinct destination ports"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "distinct": "ip.src", "min": 15, "claim": "closed ports answer RST from 15+ hosts"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 5331 frames (1..30000)
- PASS 'arp.opcode == 1' matches 538 frame(s) with 256 distinct arp.dst.proto_ipv4 value(s), expected 200..∞ [claim: ARP requests to (almost) every address of the /24]
- PASS 'arp.opcode == 1' matches 538 frame(s), at most 535 in any 5 s window, expected 100..∞ in 5 s [claim: ARP sweep: 100+ requests within 5 s]
- PASS 'tcp.flags == 0x002' matches 2300 frame(s) with 17 distinct ip.dst value(s), expected 15..∞ [claim: SYN probes to 15+ live hosts]
- PASS 'tcp.flags == 0x002' matches 2300 frame(s) with 227 distinct tcp.dstport value(s), expected 100..∞ [claim: 100+ distinct destination ports]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 2198 frame(s) with 18 distinct ip.src value(s), expected 15..∞ [claim: closed ports answer RST from 15+ hosts]
- PASS 'tcp' matches 4734 frame(s), expected 1..∞; 18 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the generator's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — window and threshold rules need a real scanner's pacing
- **Server/client:** alpine:3.20 + nmap 7.95 + python3 + iproute2 (built lab-image) for both the scanner (generator) and the clients (victim: services.py on 22, 80, 135, 139, 445, 3389)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap arp or tcp or udp or icmp` (network of `service:generator`) |
| generator | built from `lab-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | built from `lab-image/Dockerfile` | `sh /lab/clients.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-292-internal-scan-generator:latest` | `sha256:0d97816caa07` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-292-internal-scan-victim:latest` | `sha256:9aa23ba51856` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
135/tcp open  msrpc
139/tcp open  netbios-ssn
MAC Address: 3E:AF:9C:8D:98:FD (Unknown)

Nmap scan report for 172.22.0.102
Host is up (0.00012s latency).
Not shown: 146 closed tcp ports (conn-refused)
PORT    STATE SERVICE
22/tcp  open  ssh
80/tcp  open  http
135/tcp open  msrpc
139/tcp open  netbios-ssn
MAC Address: 3E:AF:9C:8D:98:FD (Unknown)

Nmap done: 4 IP addresses (4 hosts up) scanned in 0.09 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`292.internal_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
