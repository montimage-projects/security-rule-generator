# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:07:20Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Three DORA exchanges with the one server; rules 349 and 350 stay silent.

| | |
|---|---|
| Mission | DHCP spoofing: pool starvation with DHCPig, then a rogue DHCP server answering new clients, plus normal DHCP as benign |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/), [CAPEC-697](https://capec.mitre.org/data/definitions/697.html) |
| Lab | `mmt-g2-349-dhcp-spoof` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:07:18Z |
| Frames | 12 (ether, pcap) |
| Duration | 15.743534 seconds (first packet 2026-12-05 21:06:55.762058 UTC) |
| Size | 4095 bytes |
| SHA-256 | `c3ae6f47cf5628932773067b0716ff38eb22ced290bf3778f17c6c2733355409` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Server `192.0.2.66`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Server<br/>192.0.2.66<br/>service victim<br/>built from victim-image/"]
    n1["Other (broadcast)<br/>255.255.255.255"]
    n2["Other (unspecified (no address yet))<br/>0.0.0.0"]
  end
  n2 -- "6 frames" --> n1
  n0 -- "6 frames" --> n1
  n0 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Server | `192.0.2.66` | `6a:35:58:72:54:db` | `victim` (built from `victim-image/`) | 6 | 0 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 12 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `02:00:5e:10:00:01` | — | 6 | 0 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `192.0.2.66` (`victim`), `192.0.2.67` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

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

12 of 12 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Server<br/>192.0.2.66
  participant p1 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p2 as Other (broadcast)<br/>255.255.255.255
  p1->>p2: [1] 0.000 s DHCP DHCP Discover - Transaction ID 0xae59635
  p0-->>p2: [2] 3.003 s DHCP DHCP Offer    - Transaction ID 0xae59635
  p1->>p2: [3] 3.032 s DHCP DHCP Request  - Transaction ID 0xae59635
  p0-->>p2: [4] 3.036 s DHCP DHCP ACK      - Transaction ID 0xae59635
  p1->>p2: [5] 6.371 s DHCP DHCP Discover - Transaction ID 0x5e250242
  p0-->>p2: [6] 9.374 s DHCP DHCP Offer    - Transaction ID 0x5e250242
  p1->>p2: [7] 9.398 s DHCP DHCP Request  - Transaction ID 0x5e250242
  p0-->>p2: [8] 9.401 s DHCP DHCP ACK      - Transaction ID 0x5e250242
  p1->>p2: [9] 12.715 s DHCP DHCP Discover - Transaction ID 0x96f5b0ee
  p0-->>p2: [10] 15.718 s DHCP DHCP Offer    - Transaction ID 0x96f5b0ee
  p1->>p2: [11] 15.739 s DHCP DHCP Request  - Transaction ID 0x96f5b0ee
  p0-->>p2: [12] 15.744 s DHCP DHCP ACK      - Transaction ID 0x96f5b0ee
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15"]
  y-axis "frames"
  bar [1, 0, 0, 3, 0, 0, 1, 0, 0, 3, 0, 0, 1, 0, 0, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:12 bytes:3879
  ip                                     frames:12 bytes:3879
    udp                                  frames:12 bytes:3879
      dhcp                               frames:12 bytes:3879
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes         6 1827 bytes       6 1827 bytes     0.000000000        15.7389
192.0.2.66           <-> 255.255.255.255            0 0 bytes         6 2052 bytes       6 2052 bytes     3.003448000        12.7401
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 311 DHCP Discover - Transaction ID 0xae59635
    2   3.003448   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0xae59635
    3   3.032022      0.0.0.0 → 255.255.255.255 DHCP 298 DHCP Request  - Transaction ID 0xae59635
    4   3.036032   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0xae59635
    5   6.370949      0.0.0.0 → 255.255.255.255 DHCP 311 DHCP Discover - Transaction ID 0x5e250242
    6   9.374014   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x5e250242
    7   9.397871      0.0.0.0 → 255.255.255.255 DHCP 298 DHCP Request  - Transaction ID 0x5e250242
    8   9.400812   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0x5e250242
    9  12.715076      0.0.0.0 → 255.255.255.255 DHCP 311 DHCP Discover - Transaction ID 0x96f5b0ee
   10  15.718171   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x96f5b0ee
   11  15.738881      0.0.0.0 → 255.255.255.255 DHCP 298 DHCP Request  - Transaction ID 0x96f5b0ee
   12  15.743534   192.0.2.66 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0x96f5b0ee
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
  participant C as generator (3 clients)
  participant L as victim (dnsmasq)
  C->>L: DISCOVER, REQUEST x3
  L-->>C: OFFER, ACK x3
```

### References

- [T1557.003 DHCP Spoofing](https://attack.mitre.org/techniques/T1557/003/)
- [CAPEC-697 DHCP Spoofing](https://capec.mitre.org/data/definitions/697.html)
- [DHCPig](https://github.com/kamorin/DHCPig)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "min": 3, "max": 6},
  {"filter": "dhcp.option.dhcp == 5", "min": 3, "claim": "three leases acknowledged"},
  {"filter": "dhcp", "min": 1, "endpoints": 2},
  {"filter": "dhcp.option.dhcp == 2", "distinct": "dhcp.option.dhcp_server_id", "max": 1, "claim": "one DHCP server"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 12 frames (1..10000)
- PASS 'dhcp.option.dhcp == 1' matches 3 frame(s), expected 3..6
- PASS 'dhcp.option.dhcp == 5' matches 3 frame(s), expected 3..∞ [claim: three leases acknowledged]
- PASS 'dhcp' matches 12 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'dhcp.option.dhcp == 2' matches 3 frame(s) with 1 distinct dhcp.option.dhcp_server_id value(s), expected 0..1 [claim: one DHCP server]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real DHCPig against real dnsmasq; the rogue server and the benign clients are scapy emulators on the same wire
- **Server/client:** DHCPig ca83d8b (legacy pig.py) with scapy 2.5.0 on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dnsmasq 2.89 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 67 or udp port 68` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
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

Generator output (last 3 lines of [`benign.generator.log`](benign.generator.log)):

```text
lease 02:00:5e:10:00:01 192.0.2.87
lease 02:00:5e:10:00:02 192.0.2.88
lease 02:00:5e:10:00:03 192.0.2.89
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-349-dhcp-spoof`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
