# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:01:58Z; regenerate with: cyberlab doc <lab> benign.pcap -->

3 clients DORA 1.5 s apart (scapy RFC 2131 emulator); rule 1091215 stays silent.

| | |
|---|---|
| Mission | DHCP pool starvation with DHCPig (attack) vs three ordinary DHCP clients (benign) against a dnsmasq DHCP server, for a Snort 3 rule |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) |
| Lab | `1091215.sg2_dhcpig` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:57Z |
| Frames | 17 (ether, pcap) |
| Duration | 8.485281 seconds (first packet 2026-12-05 21:01:43.079413 UTC) |
| Size | 4346 bytes |
| SHA-256 | `d47306bdf3eb29e776d0e10967fa7fa756a50762312b534e6176822afcba18e1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `a6:0e:47:ab:84:b4`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.27.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>a6:0e:47:ab:84:b4<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
    n2["Other (broadcast)<br/>255.255.255.255"]
    n3["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n4["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
  end
  n3 -- "6 frames" --> n2
  n1 -- "6 frames" --> n2
  n0 -- "3 frames" --> n4
  n1 -- "2 frames" --> n4
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `a6:0e:47:ab:84:b4` | — | `generator` (`snortg2/kali-tools:20261205`) | 3 | 0 | Docker, while the lab ran |
| Server | `172.27.0.1` | `ea:9d:74:d8:4b:e5` | `victim` (`snortg2/kali-tools:20261205`) | 8 | 0 | Docker, while the lab ran |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 12 | the address itself |
| Other (unspecified (no address yet)) | `0.0.0.0` | `02:42:0a:00:00:11` | — | 6 | 0 | the address itself |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 5 | the address itself |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) | Adversary-in-the-Middle: DHCP Spoofing (attack.mitre.org/techniques/T1557/003/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1557.003 (exhaust the legitimate server, then answer as a rogue server) + DHCPig README → dhcpig 2.7.3 exhaust against a 40-address dnsmasq pool

## What it contains

- **Protocol:** DHCPv4 over UDP 67/68 (broadcast)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** DHCP starvation / rogue-DHCP preparation (T1557.003); dnsmasq DHCP server
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

17 of 17 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>a6#58;0e#58;47#58;ab#58;84#58;b4
  participant p1 as Server<br/>172.27.0.1
  participant p2 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p3 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p4 as Other (broadcast)<br/>255.255.255.255
  p1-->>p2: [1] 0.000 s ARP ARP Announcement for 172.27.0.1
  p0->>p2: [2] 0.784 s ARP ARP Announcement for 172.27.0.2
  p1-->>p2: [3] 1.000 s ARP ARP Announcement for 172.27.0.1
  p0->>p2: [4] 1.785 s ARP ARP Announcement for 172.27.0.2
  p0->>p2: [5] 2.785 s ARP ARP Announcement for 172.27.0.2
  p3->>p4: [6] 5.312 s DHCP DHCP Discover - Transaction ID 0x1000
  p1-->>p4: [7] 5.312 s DHCP DHCP Offer    - Transaction ID 0x1000
  p3->>p4: [8] 5.333 s DHCP DHCP Request  - Transaction ID 0x1000
  p1-->>p4: [9] 5.338 s DHCP DHCP ACK      - Transaction ID 0x1000
  p3->>p4: [10] 6.883 s DHCP DHCP Discover - Transaction ID 0x1001
  p1-->>p4: [11] 6.883 s DHCP DHCP Offer    - Transaction ID 0x1001
  p3->>p4: [12] 6.923 s DHCP DHCP Request  - Transaction ID 0x1001
  p1-->>p4: [13] 6.926 s DHCP DHCP ACK      - Transaction ID 0x1001
  p3->>p4: [14] 8.460 s DHCP DHCP Discover - Transaction ID 0x1002
  p1-->>p4: [15] 8.460 s DHCP DHCP Offer    - Transaction ID 0x1002
  p3->>p4: [16] 8.482 s DHCP DHCP Request  - Transaction ID 0x1002
  p1-->>p4: [17] 8.485 s DHCP DHCP ACK      - Transaction ID 0x1002
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8"]
  y-axis "frames"
  bar [1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 4, 0, 0, 4, 0, 0, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 12
  "ARP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:17 bytes:4050
  arp                                    frames:5 bytes:210
  ip                                     frames:12 bytes:3840
    udp                                  frames:12 bytes:3840
      dhcp                               frames:12 bytes:3840
```

IPv4 conversations (2, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes         6 1788 bytes       6 1788 bytes     5.311758000         3.1701
172.27.0.1           <-> 255.255.255.255            0 0 bytes         6 2052 bytes       6 2052 bytes     5.312019000         3.1733
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000 ea:9d:74:d8:4b:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    2   0.784128 a6:0e:47:ab:84:b4 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    3   1.000141 ea:9d:74:d8:4b:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.1
    4   1.784921 a6:0e:47:ab:84:b4 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    5   2.784512 a6:0e:47:ab:84:b4 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.27.0.2
    6   5.311758      0.0.0.0 → 255.255.255.255 DHCP 292 DHCP Discover - Transaction ID 0x1000
    7   5.312019   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x1000
    8   5.332702      0.0.0.0 → 255.255.255.255 DHCP 304 DHCP Request  - Transaction ID 0x1000
    9   5.337756   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0x1000
   10   6.883147      0.0.0.0 → 255.255.255.255 DHCP 292 DHCP Discover - Transaction ID 0x1001
   11   6.883312   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x1001
   12   6.923171      0.0.0.0 → 255.255.255.255 DHCP 304 DHCP Request  - Transaction ID 0x1001
   13   6.926195   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0x1001
   14   8.460035      0.0.0.0 → 255.255.255.255 DHCP 292 DHCP Discover - Transaction ID 0x1002
   15   8.460221   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP Offer    - Transaction ID 0x1002
   16   8.481833      0.0.0.0 → 255.255.255.255 DHCP 304 DHCP Request  - Transaction ID 0x1002
   17   8.485281   172.27.0.1 → 255.255.255.255 DHCP 342 DHCP ACK      - Transaction ID 0x1002
```

</details>

## Mechanism: DHCP starvation with DHCPig (T1557.003)

**Who is who:** `generator` = attacker running DHCPig 2.7.3 (Kali) on the LAN, `victim` = the legitimate DHCP server (dnsmasq, pool .100-.139). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant P as DHCPig (spoofed MACs)
  participant D as dnsmasq DHCP :67
  loop until the pool is empty
    P->>D: DHCPDISCOVER (new random chaddr, broadcast)
    D-->>P: DHCPOFFER
    P->>D: DHCPREQUEST
    D-->>P: DHCPACK
  end
  Note over P,D: legitimate clients now get no lease; a rogue server can answer them
```

### In this trace

```mermaid
sequenceDiagram
  participant C as 3 clients
  participant D as dnsmasq
  C->>D: DISCOVER, REQUEST (each client once)
  D-->>C: OFFER, ACK
```

### References

- [MITRE ATT&CK T1557.003](https://attack.mitre.org/techniques/T1557/003/)
- [DHCPig](https://github.com/kamorin/DHCPig)
- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "min": 3, "max": 6, "claim": "three ordinary clients"},
  {"filter": "dhcp.option.dhcp == 5", "min": 3},
  {"filter": "dhcp", "min": 12, "endpoints": 2},
  {"filter": "dhcp.hw.mac_addr[0:2] == de:ad", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 17 frames (1..100000)
- PASS 'dhcp.option.dhcp == 1' matches 3 frame(s), expected 3..6 [claim: three ordinary clients]
- PASS 'dhcp.option.dhcp == 5' matches 3 frame(s), expected 3..∞
- PASS 'dhcp' matches 12 frame(s), expected 12..∞; 2 distinct source(s), expected >= 2
- PASS 'dhcp.hw.mac_addr[0:2] == de:ad' matches 0 frame(s), expected 0..0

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

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 67 or udp port 68 or arp` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim benign` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh benign` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `snortg2/kali-tools:20261205` | `sha256:1b3a473103e2` | — | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `bd5e7a0a18f23ae1…` | same |
| [`gen.sh`](../gen.sh) | `75d7f2df1520b391…` | same |
| [`victim.sh`](../victim.sh) | `a34ea9e98658d3b6…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
victim=172.27.0.1 mode=benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091215.sg2_dhcpig`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
