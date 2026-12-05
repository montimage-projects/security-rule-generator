# starvation.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:12Z; regenerate with: cyberlab doc <lab> starvation.pcap -->

DHCPig default: DISCOVERs from 20+ random MACs in 10 s; rule 349: 20 distinct client MACs in DISCOVERs within 10 s; fires.

| | |
|---|---|
| Mission | DHCP spoofing: pool starvation with DHCPig, then a rogue DHCP server answering new clients, plus normal DHCP as benign |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/), [CAPEC-697](https://capec.mitre.org/data/definitions/697.html) |
| Lab | `mmt-g2-349-dhcp-spoof` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:06:11Z |
| Frames | 200 (ether, pcap) |
| Duration | 29.418719 seconds (first packet 2026-12-05 21:05:36.369210 UTC) |
| Size | 70700 bytes |
| SHA-256 | `643ffe58e6ac0f892cacce5a26a5a3ec42a2d2dd5657178037315bbce488fd2b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `192.0.2.66`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>192.0.2.66<br/>service victim<br/>built from victim-image/"]
    n1["Other (broadcast)<br/>255.255.255.255"]
    n2["Other (unspecified (no address yet))<br/>0.0.0.0"]
  end
  n2 -- "113 frames" --> n1
  n0 -- "87 frames" --> n1
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `192.0.2.66` | `ea:e3:f3:8b:65:6b` | `victim` (built from `victim-image/`) | 87 | 0 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 200 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `a2:81:03:09:7d:94` | — | 113 | 0 | the address itself |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `192.0.2.66` (`victim`), `192.0.2.67` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) | DHCP Spoofing (attack.mitre.org, fetched 2026-12-05) |
| Attack pattern (CAPEC) | [CAPEC-697](https://capec.mitre.org/data/definitions/697.html) | DHCP Spoofing (capec.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1557.003 (rogue DHCP server after the legitimate one is exhausted) and DHCPig pig.py (DISCOVER with random chaddr until the pool is empty) → pig.py, then a scapy rogue server

## What it contains

- **Protocol:** DHCPv4 over UDP 67/68
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 349 (starvation) and 350 (second DHCP server)
- **Mission scope:** DHCPv4 starvation (DHCPig) and rogue-server answers against dnsmasq, for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → starvation.pcap, rogue.pcap, benign.pcap

### Exchange

30 of 200 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Victim<br/>192.0.2.66
  participant p1 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p2 as Other (broadcast)<br/>255.255.255.255
  p1->>p2: [1] 0.000 s DHCP DHCP Discover - Transaction ID 0x3f56130
  p1->>p2: [2] 0.421 s DHCP DHCP Discover - Transaction ID 0x2adef065
  p1->>p2: [3] 0.839 s DHCP DHCP Discover - Transaction ID 0x2ab3bbf
  p1->>p2: [4] 1.256 s DHCP DHCP Discover - Transaction ID 0x138ffb2b
  p1->>p2: [5] 1.682 s DHCP DHCP Discover - Transaction ID 0x1d9cecec
  p1->>p2: [6] 2.102 s DHCP DHCP Discover - Transaction ID 0xe099b31
  p1->>p2: [7] 2.520 s DHCP DHCP Discover - Transaction ID 0x9f62998
  p1->>p2: [8] 2.935 s DHCP DHCP Discover - Transaction ID 0x2f2541d6
  p0-->>p2: [9] 3.003 s DHCP DHCP Offer    - Transaction ID 0x3f56130
  p1->>p2: [10] 3.013 s DHCP DHCP Request  - Transaction ID 0x3f56130
  p1->>p2: [11] 3.375 s DHCP DHCP Discover - Transaction ID 0x18ab7596
  p1->>p2: [12] 3.797 s DHCP DHCP Discover - Transaction ID 0x15013ccc
  p1->>p2: [13] 4.215 s DHCP DHCP Discover - Transaction ID 0x655ff30
  p1->>p2: [14] 4.634 s DHCP DHCP Discover - Transaction ID 0x97eed82
  p1->>p2: [15] 5.055 s DHCP DHCP Discover - Transaction ID 0x2f2e6226
  p1->>p2: [16] 5.475 s DHCP DHCP Discover - Transaction ID 0xa647f18
  p1->>p2: [17] 5.888 s DHCP DHCP Discover - Transaction ID 0x34df7dc8
  p0-->>p2: [18] 6.055 s DHCP DHCP Offer    - Transaction ID 0x2adef065
  p1->>p2: [19] 6.300 s DHCP DHCP Discover - Transaction ID 0x1b2c7c4c
  p1->>p2: [20] 6.726 s DHCP DHCP Discover - Transaction ID 0x11015260
  p1->>p2: [21] 7.145 s DHCP DHCP Discover - Transaction ID 0x2d2ac57f
  p1->>p2: [22] 7.569 s DHCP DHCP Discover - Transaction ID 0x2ae725e3
  p1->>p2: [23] 7.993 s DHCP DHCP Discover - Transaction ID 0x20399b5
  p1->>p2: [24] 8.418 s DHCP DHCP Discover - Transaction ID 0x136bdb4
  p1->>p2: [25] 8.841 s DHCP DHCP Discover - Transaction ID 0x2d7f9a72
  p0-->>p2: [26] 9.062 s DHCP DHCP Offer    - Transaction ID 0x2ab3bbf
  p1->>p2: [27] 9.073 s DHCP DHCP Request  - Transaction ID 0x2ab3bbf
  p1->>p2: [28] 9.260 s DHCP DHCP Discover - Transaction ID 0x129c1600
  p1->>p2: [29] 9.674 s DHCP DHCP Discover - Transaction ID 0xe873c3a
  p1->>p2: [30] 10.092 s DHCP DHCP Discover - Transaction ID 0x9130440
  Note over p0,p1: 170 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29"]
  y-axis "frames"
  bar [3, 2, 3, 4, 2, 3, 3, 3, 2, 4, 3, 2, 4, 3, 2, 5, 2, 2, 115, 10, 2, 3, 2, 3, 2, 2, 3, 2, 3, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 200
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:200 bytes:67476
  ip                                     frames:200 bytes:67476
    udp                                  frames:200 bytes:67476
      dhcp                               frames:200 bytes:67476
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes       113 37 kB         113 37 kB         0.000000000        29.4187
192.0.2.66           <-> 255.255.255.255            0 0 bytes        87 29 kB          87 29 kB         3.002758000        16.0671
```

Packets (first 40 of 200) (`tshark -n -r starvation.pcap`):

```text
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x3f56130
    2   0.421427      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2adef065
    3   0.838741      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2ab3bbf
    4   1.256144      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x138ffb2b
    5   1.681764      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1d9cecec
    6   2.101728      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xe099b31
    7   2.519593      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x9f62998
    8   2.934716      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2f2541d6
    9   3.002758   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x3f56130
   10   3.012803      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x3f56130
   11   3.374949      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x18ab7596
   12   3.796596      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x15013ccc
   13   4.214679      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x655ff30
   14   4.633667      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x97eed82
   15   5.054801      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2f2e6226
   16   5.474706      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xa647f18
   17   5.888417      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x34df7dc8
   18   6.055464   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x2adef065
   19   6.299942      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1b2c7c4c
   20   6.725761      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x11015260
   21   7.144824      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2d2ac57f
   22   7.568687      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2ae725e3
   23   7.992819      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x20399b5
   24   8.417953      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x136bdb4
   25   8.840800      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2d7f9a72
   26   9.061926   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x2ab3bbf
   27   9.072793      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x2ab3bbf
   28   9.259786      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x129c1600
   29   9.673848      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xe873c3a
   30  10.091575      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x9130440
   31  10.509875      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x9a7e67d
   32  10.929616      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xf8e0fb0
   33  11.350736      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xe0e8b2c
   34  11.767647      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x315d19a0
   35  12.135533   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x138ffb2b
   36  12.143751      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x138ffb2b
   37  12.201980      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x264cd0d3
   38  12.619901      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xd43a40d
   39  13.043780      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1019dc59
   40  13.457730      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x154a0bba
… 160 more
```

</details>

## Mechanism: DHCP starvation with DHCPig and a rogue DHCP server (T1557.003)

**Who is who:** the attacker is the lab's `generator` service (192.0.2.67: DHCPig, then the rogue server emulator); the legitimate DHCP server is the `victim` service (192.0.2.66, dnsmasq, pool .80-.94). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (DHCPig, rogue server)
  participant L as Legitimate DHCP server
  loop random client MACs
    A->>L: DISCOVER chaddr=random
    L-->>A: OFFER
    A->>L: REQUEST
    L-->>A: ACK (pool shrinks)
  end
  Note over A,L: pool empty
  A-->>A: new client DISCOVER
  A->>A: rogue OFFER/ACK, router and DNS = attacker
```

DHCPig sends DHCP DISCOVERs with a new random client hardware address each time and completes the lease, so the legitimate server runs out of addresses. A rogue DHCP server on the segment then answers new clients with the attacker as default gateway and DNS server (T1557.003). A detector keys on many distinct client MACs discovering in seconds, and on OFFER/ACK messages from a second server identifier on the segment.

### In this trace

```mermaid
sequenceDiagram
  participant A as generator (pig.py)
  participant L as victim (dnsmasq)
  A->>L: DISCOVERs from random MACs
  L-->>A: OFFER/ACK until the pool is empty
```

### References

- [T1557.003 DHCP Spoofing](https://attack.mitre.org/techniques/T1557/003/)
- [CAPEC-697 DHCP Spoofing](https://capec.mitre.org/data/definitions/697.html)
- [DHCPig](https://github.com/kamorin/DHCPig)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "distinct": "dhcp.hw.mac_addr", "min": 20, "claim": "DHCPig: DISCOVERs from many random client MACs"},
  {"filter": "dhcp.option.dhcp == 1", "window": 10, "min": 20, "claim": "more than 20 DISCOVERs in 10 s"},
  {"filter": "dhcp.option.dhcp == 2 && ip.src == 192.0.2.66", "min": 5, "claim": "the legitimate server hands out its pool"},
  {"filter": "dhcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 200 frames (1..10000)
- PASS 'dhcp.option.dhcp == 1' matches 71 frame(s) with 71 distinct dhcp.hw.mac_addr value(s), expected 20..∞ [claim: DHCPig: DISCOVERs from many random client MACs]
- PASS 'dhcp.option.dhcp == 1' matches 71 frame(s), at most 24 in any 10 s window, expected 20..∞ in 10 s [claim: more than 20 DISCOVERs in 10 s]
- PASS 'dhcp.option.dhcp == 2 && ip.src == 192.0.2.66' matches 45 frame(s), expected 5..∞ [claim: the legitimate server hands out its pool]
- PASS 'dhcp' matches 200 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode starvation"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/starvation.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/starvation.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real DHCPig against real dnsmasq; the rogue server and the benign clients are scapy emulators on the same wire
- **Server/client:** DHCPig ca83d8b (legacy pig.py) with scapy 2.5.0 on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dnsmasq 2.89 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> starvation`
- **Environment:** `MODE=starvation`, `PCAP=starvation`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/starvation.pcap udp port 67 or udp port 68` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim starvation` |
| victim | built from `victim-image/Dockerfile` | `dnsmasq -k -d --port=0 --log-dhcp --dhcp-authoritative --dhcp-range=192.0.2.80,192.0.2.94,255.255.255.224,10m --dhcp-option=3,192.0.2.66 --dhcp-option=6,192.0.2.66` |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| generator | `generator-image/Dockerfile` | https://github.com/kamorin/DHCPig/archive/ca83d8be6ad5db5f4b2e71dedba00fee28b94511.tar.gz | `sha256:89e92a2650574f5c42d0f4cf4187f6c2a4e964bab561255ee5d382ce3a0b1b09` | ca83d8be6ad5db5f4b2e71dedba00fee28b94511 | https://github.com/kamorin/DHCPig |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-mmt-g2-349-dhcp-spoof-generator:latest` | `sha256:24918de9c437` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-349-dhcp-spoof-victim:latest` | `sha256:9fd8ba8c0390` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`dhcp_peer.py`](../dhcp_peer.py) | `80285fa44cbd29b8…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `89b73a3aaeb105a4…` | same |
| [`gen.sh`](../gen.sh) | `318973c8059bff38…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `b99f557355906b9a…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `c4964cb1e0ac23f4…` | same |

Generator output (last 15 lines of [`starvation.generator.log`](starvation.generator.log)):

```text
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[ -- ] timeout waiting on dhcp packet count 2
[--->] DHCP_Discover
[--->] DHCP_Discover
[ ?? ]  		waiting for DHCP pool exhaustion...
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
[--->] DHCP_Discover
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-349-dhcp-spoof`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> starvation` with the copy as `<lab-dir>`. It regenerates `out/starvation.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
