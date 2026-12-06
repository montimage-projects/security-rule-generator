# rogue.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:48Z; regenerate with: cyberlab doc <lab> rogue.pcap -->

DHCPig 20 s then two rogue OFFER/ACK from 192.0.2.67; rule 350: OFFER/ACK from a second server id within 300 s; fires (rule 349 fires too).

| | |
|---|---|
| Mission | DHCP spoofing: pool starvation with DHCPig, then a rogue DHCP server answering new clients, plus normal DHCP as benign |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/), [CAPEC-697](https://capec.mitre.org/data/definitions/697.html) |
| Lab | `mmt-g2-349-dhcp-spoof` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:06:47Z |
| Frames | 199 (ether, pcap) |
| Duration | 21.718156 seconds (first packet 2026-12-05 21:06:19.512010 UTC) |
| Size | 69978 bytes |
| SHA-256 | `b8f1c5ef8bed804ede7c820986bce7609da4559da5c95de606eefbb1bcd0d1fb` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `192.0.2.67`** (lab service `generator`, built from `generator-image/`) attacks **Victim `192.0.2.66`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>192.0.2.67<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>192.0.2.66<br/>service victim<br/>built from victim-image/"]
    n2["Other (broadcast)<br/>255.255.255.255"]
    n3["Other (unspecified (no address yet))<br/>0.0.0.0"]
  end
  n3 -- "99 frames" --> n2
  n1 -- "96 frames" --> n2
  n0 -- "4 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `192.0.2.67` | `86:f4:69:a8:74:99` | `generator` (built from `generator-image/`) | 4 | 0 | Docker, while the lab ran |
| Victim | `192.0.2.66` | `fa:27:3c:e0:a1:d2` | `victim` (built from `victim-image/`) | 96 | 0 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 199 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `86:f4:69:a8:74:99` | — | 99 | 0 | the address itself |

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

30 of 199 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Victim<br/>192.0.2.66
  participant p1 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p2 as Other (broadcast)<br/>255.255.255.255
  p1->>p2: [1] 0.000 s DHCP DHCP Discover - Transaction ID 0x336fa806
  p1->>p2: [2] 0.418 s DHCP DHCP Discover - Transaction ID 0x3421d0aa
  p1->>p2: [3] 0.839 s DHCP DHCP Discover - Transaction ID 0x156108a9
  p1->>p2: [4] 1.258 s DHCP DHCP Discover - Transaction ID 0x2ca5a804
  p1->>p2: [5] 1.681 s DHCP DHCP Discover - Transaction ID 0x2b2b5b64
  p1->>p2: [6] 2.098 s DHCP DHCP Discover - Transaction ID 0xb039e4c
  p1->>p2: [7] 2.516 s DHCP DHCP Discover - Transaction ID 0xd0926fb
  p1->>p2: [8] 2.949 s DHCP DHCP Discover - Transaction ID 0x13951abd
  p0-->>p2: [9] 3.003 s DHCP DHCP Offer    - Transaction ID 0x336fa806
  p1->>p2: [10] 3.015 s DHCP DHCP Request  - Transaction ID 0x336fa806
  p1->>p2: [11] 3.380 s DHCP DHCP Discover - Transaction ID 0x18619c9a
  p1->>p2: [12] 3.797 s DHCP DHCP Discover - Transaction ID 0x2ed1b739
  p1->>p2: [13] 4.216 s DHCP DHCP Discover - Transaction ID 0x1fb4f1f5
  p1->>p2: [14] 4.634 s DHCP DHCP Discover - Transaction ID 0x228b03ae
  p1->>p2: [15] 5.049 s DHCP DHCP Discover - Transaction ID 0x2f7522f1
  p1->>p2: [16] 5.469 s DHCP DHCP Discover - Transaction ID 0x3584eeea
  p1->>p2: [17] 5.895 s DHCP DHCP Discover - Transaction ID 0x19c5e31a
  p0-->>p2: [18] 6.304 s DHCP DHCP Offer    - Transaction ID 0x3421d0aa
  p1->>p2: [19] 6.316 s DHCP DHCP Request  - Transaction ID 0x3421d0aa
  p1->>p2: [20] 6.318 s DHCP DHCP Discover - Transaction ID 0x10c80db9
  p1->>p2: [21] 6.732 s DHCP DHCP Discover - Transaction ID 0x197e7a08
  p1->>p2: [22] 7.151 s DHCP DHCP Discover - Transaction ID 0x4f55134
  p1->>p2: [23] 7.570 s DHCP DHCP Discover - Transaction ID 0x8d98958
  p1->>p2: [24] 7.990 s DHCP DHCP Discover - Transaction ID 0xeabcf86
  p1->>p2: [25] 8.412 s DHCP DHCP Discover - Transaction ID 0x1e78c08c
  p1->>p2: [26] 8.829 s DHCP DHCP Discover - Transaction ID 0x54a407c
  p1->>p2: [27] 9.257 s DHCP DHCP Discover - Transaction ID 0x19e58afd
  p0-->>p2: [28] 9.307 s DHCP DHCP Offer    - Transaction ID 0x156108a9
  p1->>p2: [29] 9.319 s DHCP DHCP Request  - Transaction ID 0x156108a9
  p1->>p2: [30] 9.680 s DHCP DHCP Discover - Transaction ID 0x83701ab
  Note over p0,p1: 169 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21"]
  y-axis "frames"
  bar [3, 2, 3, 4, 2, 3, 4, 3, 2, 4, 3, 2, 4, 3, 2, 4, 3, 2, 103, 34, 4, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 199
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:199 bytes:66770
  ip                                     frames:199 bytes:66770
    udp                                  frames:199 bytes:66770
      dhcp                               frames:199 bytes:66770
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes        99 32 kB          99 32 kB         0.000000000        21.6431
192.0.2.66           <-> 255.255.255.255            0 0 bytes        96 32 kB          96 32 kB         3.002902000        18.6404
192.0.2.67           <-> 255.255.255.255            0 0 bytes         4 1264 bytes       4 1264 bytes    20.040001000         1.6782
```

Packets (first 40 of 199) (`tshark -n -r rogue.pcap`):

```text
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x336fa806
    2   0.417975      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x3421d0aa
    3   0.838855      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x156108a9
    4   1.258163      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2ca5a804
    5   1.680961      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2b2b5b64
    6   2.097893      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xb039e4c
    7   2.516008      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xd0926fb
    8   2.948963      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x13951abd
    9   3.002902   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x336fa806
   10   3.015031      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x336fa806
   11   3.380128      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x18619c9a
   12   3.797103      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2ed1b739
   13   4.216163      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1fb4f1f5
   14   4.633983      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x228b03ae
   15   5.049213      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x2f7522f1
   16   5.468982      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x3584eeea
   17   5.895098      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x19c5e31a
   18   6.304062   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x3421d0aa
   19   6.316127      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x3421d0aa
   20   6.318049      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x10c80db9
   21   6.731952      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x197e7a08
   22   7.151009      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x4f55134
   23   7.569978      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x8d98958
   24   7.990156      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xeabcf86
   25   8.412125      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1e78c08c
   26   8.829130      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x54a407c
   27   9.257092      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x19e58afd
   28   9.306741   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x156108a9
   29   9.319171      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x156108a9
   30   9.680162      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x83701ab
   31  10.101045      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x15a566be
   32  10.522980      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x33d408d2
   33  10.949008      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x18fca40a
   34  11.371172      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xa6a00f6
   35  11.793988      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0xfda4fea
   36  12.229165      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x16970bf2
   37  12.383741   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x2ca5a804
   38  12.392166      0.0.0.0 → 255.255.255.255 DHCP 320 DHCP Request  - Transaction ID 0x2ca5a804
   39  12.651165      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x22ffced
   40  13.072957      0.0.0.0 → 255.255.255.255 DHCP 342 DHCP Discover - Transaction ID 0x1b68f86a
… 159 more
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
  participant A as generator
  participant L as victim (dnsmasq)
  A->>L: 20 s of pig.py
  A->>A: 2 new clients served by the rogue server 192.0.2.67
```

### References

- [T1557.003 DHCP Spoofing](https://attack.mitre.org/techniques/T1557/003/)
- [CAPEC-697 DHCP Spoofing](https://capec.mitre.org/data/definitions/697.html)
- [DHCPig](https://github.com/kamorin/DHCPig)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 2 && dhcp.option.dhcp_server_id == 192.0.2.66", "min": 5, "claim": "legitimate OFFERs during the starvation"},
  {"filter": "dhcp.option.dhcp == 2 && dhcp.option.dhcp_server_id == 192.0.2.67", "min": 2, "claim": "rogue OFFERs from a second server"},
  {"filter": "dhcp.option.dhcp == 5 && dhcp.option.dhcp_server_id == 192.0.2.67", "min": 2, "claim": "rogue ACKs"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 199 frames (1..10000)
- PASS 'dhcp.option.dhcp == 2 && dhcp.option.dhcp_server_id == 192.0.2.66' matches 47 frame(s), expected 5..∞ [claim: legitimate OFFERs during the starvation]
- PASS 'dhcp.option.dhcp == 2 && dhcp.option.dhcp_server_id == 192.0.2.67' matches 2 frame(s), expected 2..∞ [claim: rogue OFFERs from a second server]
- PASS 'dhcp.option.dhcp == 5 && dhcp.option.dhcp_server_id == 192.0.2.67' matches 2 frame(s), expected 2..∞ [claim: rogue ACKs]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode rogue"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/rogue.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/rogue.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real DHCPig against real dnsmasq; the rogue server and the benign clients are scapy emulators on the same wire
- **Server/client:** DHCPig ca83d8b (legacy pig.py) with scapy 2.5.0 on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dnsmasq 2.89 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> rogue`
- **Environment:** `MODE=rogue`, `PCAP=rogue`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/rogue.pcap udp port 67 or udp port 68` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim rogue` |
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

Generator output (last 15 lines of [`rogue.generator.log`](rogue.generator.log)):

```text
[--->] DHCP_Request 192.0.2.80
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.80 for MAC=[de:ad:01:0b:b4:6b]
[--->] DHCP_Request 192.0.2.80
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.91 for MAC=[de:ad:28:1b:e5:94]
[--->] DHCP_Request 192.0.2.91
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.82 for MAC=[de:ad:07:4a:69:0a]
[--->] DHCP_Request 192.0.2.82
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.84 for MAC=[de:ad:18:50:79:45]
[--->] DHCP_Request 192.0.2.84
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.80 for MAC=[de:ad:05:23:5f:5c]
[--->] DHCP_Request 192.0.2.80
[--->] DHCP_Discover
[<---] DHCP_Offer   fa:27:3c:e0:a1:d2	192.0.2.66 IP: 192.0.2.83 for MAC=[de:ad:21:0a:f0:30]
[--->] DHCP_Request 192.0.2.83
[--->] DHCP_Discover
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-349-dhcp-spoof`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> rogue` with the copy as `<lab-dir>`. It regenerates `out/rogue.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
