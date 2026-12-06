# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:31Z; regenerate with: cyberlab doc <lab> attack.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) |
| Lab | `g2suri-dhcp` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:49:51Z |
| Frames | 243 (ether, pcap) |
| Duration | 34.584388 seconds (first packet 2026-12-05 20:49:12.620722 UTC) |
| Size | 78599 bytes |
| SHA-256 | `a09a7b5440701c56d17954e96cccfe82145382b82da29f0e533717e3529adc02` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
    n1["Other (broadcast)<br/>255.255.255.255"]
    n2["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n2 -- "120 frames" --> n1
  n0 -- "100 frames" --> n1
  n0 -- "20 frames" --> n3
  n2 -- "3 frames" --> n3
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `172.27.0.1` | `66:74:70:54:cc:b4` | `victim` (`g2suri/tools:1`) | 120 | 0 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 220 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `06:61:40:f6:da:71` | — | 123 | 0 | the address itself |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 23 | the address itself |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 243 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Victim<br/>172.27.0.1
  participant p1 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p2 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p3 as Other (broadcast)<br/>255.255.255.255
  p0-->>p1: [1] 0.000 s ARP ARP Announcement for 172.27.0.1
  p2->>p1: [2] 0.686 s ARP ARP Announcement for 172.27.0.2
  p0-->>p1: [3] 1.000 s ARP ARP Announcement for 172.27.0.1
  p2->>p1: [4] 1.687 s ARP ARP Announcement for 172.27.0.2
  p2->>p1: [5] 2.687 s ARP ARP Announcement for 172.27.0.2
  p2->>p3: [6] 4.856 s DHCP DHCP Discover - Transaction ID 0x28e5cb41
  p0-->>p1: [7] 4.857 s ARP Who has 172.27.0.229? Tell 172.27.0.1
  p2->>p3: [8] 5.282 s DHCP DHCP Discover - Transaction ID 0x2a449d96
  p2->>p3: [9] 5.706 s DHCP DHCP Discover - Transaction ID 0x104850fc
  p0-->>p1: [10] 5.872 s ARP Who has 172.27.0.229? Tell 172.27.0.1
  p2->>p3: [11] 6.126 s DHCP DHCP Discover - Transaction ID 0xa7ac581
  p2->>p3: [12] 6.554 s DHCP DHCP Discover - Transaction ID 0x15f86e01
  p0-->>p1: [13] 6.897 s ARP Who has 172.27.0.229? Tell 172.27.0.1
  p2->>p3: [14] 6.974 s DHCP DHCP Discover - Transaction ID 0x14b8b7f3
  p2->>p3: [15] 7.394 s DHCP DHCP Discover - Transaction ID 0x93938a8
  p2->>p3: [16] 7.821 s DHCP DHCP Discover - Transaction ID 0x1e21b73f
  p0-->>p3: [17] 7.860 s DHCP DHCP Offer    - Transaction ID 0x28e5cb41
  p0-->>p1: [18] 7.860 s ARP Who has 172.27.0.230? Tell 172.27.0.1
  p2->>p3: [19] 8.247 s DHCP DHCP Discover - Transaction ID 0x34566aa3
  p2->>p3: [20] 8.676 s DHCP DHCP Discover - Transaction ID 0x2314735
  p0-->>p1: [21] 8.881 s ARP Who has 172.27.0.230? Tell 172.27.0.1
  p2->>p3: [22] 9.098 s DHCP DHCP Discover - Transaction ID 0x2694c6ef
  p2->>p3: [23] 9.515 s DHCP DHCP Discover - Transaction ID 0x303537ef
  p0-->>p1: [24] 9.904 s ARP Who has 172.27.0.230? Tell 172.27.0.1
  p2->>p3: [25] 9.938 s DHCP DHCP Discover - Transaction ID 0xbb64442
  p2->>p3: [26] 10.360 s DHCP DHCP Discover - Transaction ID 0x234720ce
  p2->>p3: [27] 10.790 s DHCP DHCP Discover - Transaction ID 0x2cd1f5af
  p0-->>p3: [28] 10.923 s DHCP DHCP Offer    - Transaction ID 0x2a449d96
  p0-->>p1: [29] 10.924 s ARP Who has 172.27.0.204? Tell 172.27.0.1
  p2->>p3: [30] 10.941 s DHCP DHCP Request  - Transaction ID 0x2a449d96
  Note over p0,p1: 213 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34"]
  y-axis "frames"
  bar [4, 1, 5, 8, 7, 8, 8, 7, 7, 7, 11, 120, 26, 8, 5, 4, 5, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 220
  "ARP" : 23
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:243 bytes:74687
  arp                                    frames:23 bytes:966
  ip                                     frames:220 bytes:73721
    udp                                  frames:220 bytes:73721
      dhcp                               frames:220 bytes:73721
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes       120 39 kB         120 39 kB         4.856404000        29.7280
172.27.0.1           <-> 255.255.255.255            0 0 bytes       100 34 kB         100 34 kB         7.859889000        18.2443
```

Packets (first 40 of 243) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    2   0.686184 06:61:40:f6:da:71 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    3   0.999922 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    4   1.687016 06:61:40:f6:da:71 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    5   2.686836 06:61:40:f6:da:71 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    6   4.856404      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x28e5cb41
    7   4.856578 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.229? Tell 172.27.0.1
    8   5.282253      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2a449d96
    9   5.706309      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x104850fc
   10   5.871816 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.229? Tell 172.27.0.1
   11   6.126122      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xa7ac581
   12   6.554069      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x15f86e01
   13   6.896814 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.229? Tell 172.27.0.1
   14   6.974099      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x14b8b7f3
   15   7.394059      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x93938a8
   16   7.821185      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1e21b73f
   17   7.859889   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x28e5cb41
   18   7.860035 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.230? Tell 172.27.0.1
   19   8.247203      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x34566aa3
   20   8.676157      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2314735
   21   8.880817 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.230? Tell 172.27.0.1
   22   9.098093      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2694c6ef
   23   9.515077      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x303537ef
   24   9.903822 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.230? Tell 172.27.0.1
   25   9.938104      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xbb64442
   26  10.360062      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x234720ce
   27  10.790107      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2cd1f5af
   28  10.923459   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x2a449d96
   29  10.923613 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.204? Tell 172.27.0.1
   30  10.941091      0.0.0.0 → 255.255.255.255 DHCP 311 DHCP Request  - Transaction ID 0x2a449d96
   31  11.216280      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x184e913e
   32  11.638116      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1204376
   33  11.952820 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.204? Tell 172.27.0.1
   34  12.057059      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x3d0a967
   35  12.473108      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x182612e4
   36  12.905083      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1b3d21
   37  12.975822 66:74:70:54:cc:b4 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.27.0.204? Tell 172.27.0.1
   38  13.340489      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x243f8dbb
   39  13.762135      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x24c52c3a
   40  13.931964   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x104850fc
… 203 more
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
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1557.003 DHCP Spoofing (attack.mitre.org/techniques/T1557/003/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "distinct": "dhcp.hw.mac_addr", "min": 20, "claim": "DISCOVERs with many random chaddr (starvation)"},
  {"filter": "dhcp.option.dhcp == 1 && dhcp.option.ip_address_lease_time == 10000", "min": 20, "claim": "pig.py DISCOVER option 51 lease_time 10000"},
  {"filter": "dhcp.option.dhcp == 2", "min": 5, "claim": "server OFFERs"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 243 frames (1..10000)
- PASS 'dhcp.option.dhcp == 1' matches 71 frame(s) with 71 distinct dhcp.hw.mac_addr value(s), expected 20..∞ [claim: DISCOVERs with many random chaddr (starvation)]
- PASS 'dhcp.option.dhcp == 1 && dhcp.option.ip_address_lease_time == 10000' matches 71 frame(s), expected 20..∞ [claim: pig.py DISCOVER option 51 lease_time 10000]
- PASS 'dhcp.option.dhcp == 2' matches 51 frame(s), expected 5..∞ [claim: server OFFERs]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 67 or udp port 68 or arp or icmp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh attack` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh attack` |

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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[ -- ] timeout waiting on dhcp packet count 1
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dhcp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
