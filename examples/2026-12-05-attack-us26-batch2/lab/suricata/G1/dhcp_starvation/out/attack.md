# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:20:35Z; regenerate with: cyberlab doc <lab> attack.pcap -->

DISCOVER flood; benign.pcap - one ordinary lease.

| | |
|---|---|
| Mission | DHCP starvation lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `dhcp_starvation` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:20:34Z |
| Frames | 220 (ether, pcap) |
| Duration | 6.700275 seconds (first packet 2026-12-05 21:20:23.171937 UTC) |
| Size | 68664 bytes |
| SHA-256 | `4387cf5ffd27b486c5567f9cac7e9519500e754f767e12ac54a0ef1a004849d8` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

No host role could be told from the trace. The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n1["Other (broadcast)<br/>255.255.255.255"]
  end
  n0 -- "220 frames" --> n1
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Other (unspecified (no address yet)) | `0.0.0.0` | `36:b8:81:3b:a1:c8` | — | 220 | 0 | the address itself |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 220 | the address itself |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Service Exhaustion Flood (chosen by description) |
| Weakness (CWE) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | — |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | . |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** a scapy DISCOVER flood with random source MACs (220 DISCOVERs ~30/s), a source-faithful emulator of DHCPig/yersinia wire behaviour; dnsmasq 2.90 present as the target server. Benign: one ordinary DISCOVER.

## What it contains

- **Protocol:** DHCPv4 over UDP 67/68 (BOOTP).
- **Made for:** security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe dhcp.
- **Mission scope:** DHCPig (pig.py, kamorin legacy-final) DHCP DISCOVER flood with random client MACs against a dnsmasq DHCP server on a TEST-NET /27; T1499.002 DHCP starvation.

### Exchange

30 of 220 frames, in order, from `tshark -n`: dashed arrows are sent by the responder, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p1 as Other (broadcast)<br/>255.255.255.255
  p0->>p1: [1] 0.000 s DHCP DHCP Discover - Transaction ID 0xf3c90217
  p0->>p1: [2] 0.030 s DHCP DHCP Discover - Transaction ID 0xae2244c
  p0->>p1: [3] 0.061 s DHCP DHCP Discover - Transaction ID 0x8e66d898
  p0->>p1: [4] 0.091 s DHCP DHCP Discover - Transaction ID 0xb124c514
  p0->>p1: [5] 0.122 s DHCP DHCP Discover - Transaction ID 0xe8b1d4ba
  p0->>p1: [6] 0.152 s DHCP DHCP Discover - Transaction ID 0xb3c7935f
  p0->>p1: [7] 0.183 s DHCP DHCP Discover - Transaction ID 0x71ccd4d
  p0->>p1: [8] 0.213 s DHCP DHCP Discover - Transaction ID 0xe5c5730f
  p0->>p1: [9] 0.244 s DHCP DHCP Discover - Transaction ID 0x58aefaed
  p0->>p1: [10] 0.274 s DHCP DHCP Discover - Transaction ID 0x529f6b33
  p0->>p1: [11] 0.305 s DHCP DHCP Discover - Transaction ID 0x255a589a
  p0->>p1: [12] 0.335 s DHCP DHCP Discover - Transaction ID 0xa6efd8ec
  p0->>p1: [13] 0.366 s DHCP DHCP Discover - Transaction ID 0x8b286efc
  p0->>p1: [14] 0.396 s DHCP DHCP Discover - Transaction ID 0x384a917f
  p0->>p1: [15] 0.427 s DHCP DHCP Discover - Transaction ID 0x4f976e47
  p0->>p1: [16] 0.457 s DHCP DHCP Discover - Transaction ID 0xb1878980
  p0->>p1: [17] 0.488 s DHCP DHCP Discover - Transaction ID 0x2f33b151
  p0->>p1: [18] 0.518 s DHCP DHCP Discover - Transaction ID 0x79bb9714
  p0->>p1: [19] 0.549 s DHCP DHCP Discover - Transaction ID 0xe89ae4ef
  p0->>p1: [20] 0.579 s DHCP DHCP Discover - Transaction ID 0xb66ce59e
  p0->>p1: [21] 0.610 s DHCP DHCP Discover - Transaction ID 0xd52fc30b
  p0->>p1: [22] 0.640 s DHCP DHCP Discover - Transaction ID 0x9c15944c
  p0->>p1: [23] 0.670 s DHCP DHCP Discover - Transaction ID 0xcd20c25b
  p0->>p1: [24] 0.701 s DHCP DHCP Discover - Transaction ID 0x13d5aa38
  p0->>p1: [25] 0.731 s DHCP DHCP Discover - Transaction ID 0x8df5c698
  p0->>p1: [26] 0.762 s DHCP DHCP Discover - Transaction ID 0xc039b633
  p0->>p1: [27] 0.792 s DHCP DHCP Discover - Transaction ID 0x535da833
  p0->>p1: [28] 0.823 s DHCP DHCP Discover - Transaction ID 0x51f84a69
  p0->>p1: [29] 0.853 s DHCP DHCP Discover - Transaction ID 0xb6c7bdf
  p0->>p1: [30] 0.884 s DHCP DHCP Discover - Transaction ID 0xf87a5cfe
  Note over p0,p1: 190 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5"]
  y-axis "frames"
  bar [17, 16, 17, 16, 16, 17, 16, 16, 17, 16, 16, 17, 16, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 220
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:220 bytes:65120
  ip                                     frames:220 bytes:65120
    udp                                  frames:220 bytes:65120
      dhcp                               frames:220 bytes:65120
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes       220 65 kB         220 65 kB         0.000000000         6.7003
```

Packets (first 40 of 220) (`tshark -n -r attack.pcap`):

```text
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xf3c90217
    2   0.030477      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xae2244c
    3   0.060961      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x8e66d898
    4   0.091470      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xb124c514
    5   0.122001      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xe8b1d4ba
    6   0.152476      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xb3c7935f
    7   0.182953      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x71ccd4d
    8   0.213430      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xe5c5730f
    9   0.243831      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x58aefaed
   10   0.274276      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x529f6b33
   11   0.304780      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x255a589a
   12   0.335235      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xa6efd8ec
   13   0.365727      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x8b286efc
   14   0.396237      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x384a917f
   15   0.426685      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x4f976e47
   16   0.457106      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xb1878980
   17   0.487581      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x2f33b151
   18   0.518075      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x79bb9714
   19   0.548664      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xe89ae4ef
   20   0.579125      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xb66ce59e
   21   0.609580      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xd52fc30b
   22   0.640067      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x9c15944c
   23   0.670494      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xcd20c25b
   24   0.700941      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x13d5aa38
   25   0.731437      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x8df5c698
   26   0.761902      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xc039b633
   27   0.792325      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x535da833
   28   0.822704      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x51f84a69
   29   0.853173      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xb6c7bdf
   30   0.883621      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xf87a5cfe
   31   0.914009      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xaa200f4b
   32   0.944621      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xc778186
   33   0.975255      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x8f10590e
   34   1.005936      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x67dbbff4
   35   1.036565      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x4ba3b2ec
   36   1.067271      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x6873bea5
   37   1.098022      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0xa5503e19
   38   1.128685      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x253b02b1
   39   1.159274      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x20ad2891
   40   1.189934      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x8c6d5a51
… 180 more
```

</details>

## Mechanism: DHCP starvation lab

198.51.100.3 (DHCPig) floods DHCP DISCOVERs with random chaddr to the dnsmasq DHCP server 198.51.100.2, exhausting the lease pool. Capture in victim netns (udp 67/68). Benign: one normal DISCOVER/OFFER/REQUEST exchange.

### In this trace

_`mechanism.md` has no `## attack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002 (attack.mitre.org), fetched this run.
- DHCPig kamorin/DHCPig (pig.py), yersinia dhcp.c.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.type == 1", "min": 50, "claim": "a DHCP DISCOVER flood (>=50 DISCOVERs) - starvation"},
  {"filter": "dhcp.type == 1", "distinct": "dhcp.hw.mac_addr", "min": 20, "claim": "many distinct client hardware addresses (random chaddr)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 220 frames (1..40000)
- PASS 'dhcp.type == 1' matches 220 frame(s), expected 50..∞ [claim: a DHCP DISCOVER flood (>=50 DISCOVERs) - starvation]
- PASS 'dhcp.type == 1' matches 220 frame(s) with 220 distinct dhcp.hw.mac_addr value(s), expected 20..∞ [claim: many distinct client hardware addresses (random chaddr)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real pig.py scapy framing + real dnsmasq.
- **Server/client:** g1suri-dnsmasq (dnsmasq 2.90) DHCP server; g1suri-dosgen generator (python3-scapy 2.5.0 DISCOVER flood).
- **Stand-ins:** 198.51.100.2 server, 198.51.100.3 attacker.
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 67 or udp port 68` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/dhcp_driver.sh attack` |
| victim | `g1suri-dnsmasq:test` | `dnsmasq -k -d --interface=eth0 --bind-interfaces --port=0 --no-resolv --dhcp-authoritative --dhcp-range=203.0.113.100,203.0.113.120,2m` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g1suri-dnsmasq:test` | `sha256:6777b7e7989d` | — | linux/arm64 |
| `g1suri-dosgen:test` | `sha256:981c0f2a0db8` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_client.py`](../benign_client.py) | `d63ce6aedf79c1c8…` | same |
| [`dhcp_driver.sh`](../dhcp_driver.sh) | `6f11ce85cd08ef90…` | same |
| [`dhcp_flood.py`](../dhcp_flood.py) | `7ffb6cf0633f4c1b…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a841c815db58ee1d…` | same |

Generator output (last 3 lines of [`attack.generator.log`](attack.generator.log)):

```text
ifaces=['lo', 'tunl0', 'eth0'] using=eth0
dhcp_flood mode=attack sent=220 src=36:b8:81:3b:a1:c8
dhcp_driver attack done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dhcp_starvation`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
