# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:31Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) |
| Lab | `g2suri-dhcp` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:50:11Z |
| Frames | 28 (ether, pcap) |
| Duration | 11.895109 seconds (first packet 2026-12-05 20:49:55.287894 UTC) |
| Size | 5400 bytes |
| SHA-256 | `ebe635a3ac90cab15c17e528ab403c60eab73a1a0d03488e5427aa9a41a78580` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 4 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
    n2["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
    n3["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>172.27.0.212"]
    n5["Other (broadcast)<br/>255.255.255.255"]
  end
  n3 -- "8 frames" --> n2
  n1 -- "5 frames" --> n2
  n1 -- "5 frames" --> n4
  n0 -- "5 frames" --> n1
  n3 -- "4 frames" --> n5
  n1 -- "1 frame" --> n3
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `aa:5d:f0:7c:15:3e` | `generator` (`g2suri/tools:1`) | 5 | 0 | Docker, while the lab ran |
| Server | `172.27.0.1` | `c6:f0:77:21:81:62` | `victim` (`g2suri/tools:1`) | 11 | 5 | Docker, while the lab ran |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 13 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `aa:5d:f0:7c:15:3e` | — | 12 | 1 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `172.27.0.212` | — | — | 0 | 5 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 4 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) | DHCP Spoofing (attack.mitre.org/techniques/T1557/003/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack.pcap: pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230)

## What it contains

- **Protocol:** see docker-compose capture filter (udp port 67 or udp port 68 or arp or icmp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack.pcap, benign.pcap)

### Exchange

28 of 28 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p3 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p4 as Other (broadcast)<br/>255.255.255.255
  participant p5 as Other (no lab container had it: spoofed or outside the lab)<br/>172.27.0.212
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 172.27.0.1
  p3->>p2: [2] 0.675 s ARP ARP Announcement for 172.27.0.2
  p1-->>p2: [3] 0.999 s ARP ARP Announcement for 172.27.0.1
  p3->>p2: [4] 1.675 s ARP ARP Announcement for 172.27.0.2
  p3->>p2: [5] 2.675 s ARP ARP Announcement for 172.27.0.2
  p3->>p4: [6] 4.809 s DHCP DHCP Discover - Transaction ID 0x8124d502
  p1-->>p2: [7] 4.809 s ARP Who has 172.27.0.212? Tell 172.27.0.1
  p1-->>p2: [8] 5.830 s ARP Who has 172.27.0.212? Tell 172.27.0.1
  p1-->>p2: [9] 6.853 s ARP Who has 172.27.0.212? Tell 172.27.0.1
  p1-->>p5: [10] 7.812 s ICMP Echo (ping) request  id=0x0a9c, seq=0/0, ttl=64
  p3->>p2: [11] 7.812 s ARP Who has 172.27.0.212? Tell 172.27.0.2
  p1-->>p5: [12] 7.812 s DHCP DHCP Offer    - Transaction ID 0x8124d502
  p3->>p4: [13] 7.812 s DHCP DHCP Request  - Transaction ID 0x8124d502
  p1-->>p5: [14] 7.825 s DHCP DHCP ACK      - Transaction ID 0x8124d502
  p3->>p2: [15] 8.837 s ARP Who has 172.27.0.212? Tell 172.27.0.2
  p3->>p2: [16] 9.861 s ARP Who has 172.27.0.212? Tell 172.27.0.2
  p3->>p2: [17] 10.845 s ARP Who has 172.27.0.1? Tell 172.27.0.2
  p1-->>p3: [18] 10.845 s ARP 172.27.0.1 is at c6:f0:77:21:81:62
  p0->>p1: [19] 10.845 s DHCP DHCP Release  - Transaction ID 0xe5666578
  p0->>p1: [20] 10.886 s ICMP Destination unreachable (Host unreachable)
  p0->>p1: [21] 10.886 s ICMP Destination unreachable (Host unreachable)
  p0->>p1: [22] 10.886 s ICMP Destination unreachable (Host unreachable)
  p3->>p4: [23] 11.875 s DHCP DHCP Discover - Transaction ID 0xc9b19433
  p1-->>p5: [24] 11.875 s DHCP DHCP Offer    - Transaction ID 0xc9b19433
  p0->>p1: [25] 11.875 s ICMP Redirect             (Redirect for host)
  p3->>p2: [26] 11.875 s ARP Who has 172.27.0.212? Tell 172.27.0.2
  p3->>p4: [27] 11.893 s DHCP DHCP Request  - Transaction ID 0xc9b19433
  p1-->>p5: [28] 11.895 s DHCP DHCP ACK      - Transaction ID 0xc9b19433
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11", "11.5"]
  y-axis "frames"
  bar [1, 2, 0, 1, 0, 1, 0, 0, 0, 2, 0, 1, 0, 1, 0, 5, 0, 1, 0, 1, 0, 6, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ARP" : 14
  "DHCP" : 9
  "ICMP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:28 bytes:4928
  arp                                    frames:14 bytes:588
  ip                                     frames:14 bytes:4340
    udp                                  frames:9 bytes:3078
      dhcp                               frames:9 bytes:3078
    icmp                                 frames:5 bytes:1262
      dhcp                               frames:2 bytes:740
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.1           <-> 172.27.0.212               0 0 bytes         5 1430 bytes       5 1430 bytes     7.812292000         4.0828
172.27.0.2           <-> 172.27.0.1                 0 0 bytes         5 1542 bytes       5 1542 bytes    10.845477000         1.0294
0.0.0.0              <-> 255.255.255.255            0 0 bytes         4 1368 bytes       4 1368 bytes     4.809096000         7.0836
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000 c6:f0:77:21:81:62 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    2   0.674613 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    3   0.999436 c6:f0:77:21:81:62 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    4   1.674964 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    5   2.674793 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    6   4.809096      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x8124d502
    7   4.809292 c6:f0:77:21:81:62 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.1
    8   5.829644 c6:f0:77:21:81:62 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.1
    9   6.852646 c6:f0:77:21:81:62 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.1
   10   7.812292   172.27.0.1 → 172.27.0.212 ICMP 62 Echo (ping) request  id=0x0a9c, seq=0/0, ttl=64
   11   7.812348 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.2
   12   7.812393   172.27.0.1 → 172.27.0.212 DHCP 342 DHCP Offer    - Transaction ID 0x8124d502
   13   7.812499      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Request  - Transaction ID 0x8124d502
   14   7.824593   172.27.0.1 → 172.27.0.212 DHCP 342 DHCP ACK      - Transaction ID 0x8124d502
   15   8.836674 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.2
   16   9.860672 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.2
   17  10.845424 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.1? Tell 172.27.0.2
   18  10.845469 c6:f0:77:21:81:62 → aa:5d:f0:7c:15:3e ARP 42 172.27.0.1 is at c6:f0:77:21:81:62
   19  10.845477   172.27.0.2 → 172.27.0.1   DHCP 342 DHCP Release  - Transaction ID 0xe5666578
   20  10.885698   172.27.0.2 → 172.27.0.1   ICMP 90 Destination unreachable (Host unreachable)
   21  10.885698   172.27.0.2 → 172.27.0.1   ICMP 370 Destination unreachable (Host unreachable)
   22  10.885698   172.27.0.2 → 172.27.0.1   ICMP 370 Destination unreachable (Host unreachable)
   23  11.874665      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xc9b19433
   24  11.874879   172.27.0.1 → 172.27.0.212 DHCP 342 DHCP Offer    - Transaction ID 0xc9b19433
   25  11.874906   172.27.0.2 → 172.27.0.1   ICMP 370 Redirect             (Redirect for host)
   26  11.874907 aa:5d:f0:7c:15:3e → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.212? Tell 172.27.0.2
   27  11.892671      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Request  - Transaction ID 0xc9b19433
   28  11.895109   172.27.0.1 → 172.27.0.212 DHCP 342 DHCP ACK      - Transaction ID 0xc9b19433
```

</details>

## Mechanism: DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230)
  V-->>G: server replies
```

Attack traces: attack.pcap: pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230).
Benign traces: benign.pcap: dhclient lease+release then busybox udhcpc lease.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1557.003 DHCP Spoofing (attack.mitre.org/techniques/T1557/003/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "min": 2},
  {"filter": "dhcp.option.dhcp == 5", "min": 1, "claim": "ACK"},
  {"filter": "dhcp.option.dhcp == 1", "distinct": "dhcp.hw.mac_addr", "max": 1}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 28 frames (1..10000)
- PASS 'dhcp.option.dhcp == 1' matches 2 frame(s), expected 2..∞
- PASS 'dhcp.option.dhcp == 5' matches 3 frame(s), expected 1..∞ [claim: ACK]
- PASS 'dhcp.option.dhcp == 1' matches 2 frame(s) with 1 distinct dhcp.hw.mac_addr value(s), expected 0..1

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 67 or udp port 68 or arp or icmp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh benign` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh benign` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:1` | `sha256:7965b7b966f0` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `671b308344ff8437…` | same |
| [`gen.sh`](../gen.sh) | `54151aeafa8f143e…` | same |
| [`victim.sh`](../victim.sh) | `1c0b0dc083b0e328…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
Internet Systems Consortium DHCP Client 4.4.3-P1
Copyright 2004-2022 Internet Systems Consortium.
All rights reserved.
For info, please visit https://www.isc.org/software/dhcp/

Listening on LPF/eth0/aa:5d:f0:7c:15:3e
Sending on   LPF/eth0/aa:5d:f0:7c:15:3e
Sending on   Socket/fallback
xid: warning: no netdev with useable HWADDR found for seed's uniqueness enforcement
xid: rand init seed (0x70b87afe) built using gethostid
DHCPRELEASE of 172.27.0.212 on eth0 to 172.27.0.1 port 67 (xid=0x15b2980e)
udhcpc: started, v1.36.1
udhcpc: broadcasting discover
udhcpc: broadcasting select for 172.27.0.212, server 172.27.0.1
udhcpc: lease of 172.27.0.212 obtained from 172.27.0.1, lease time 120
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dhcp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
