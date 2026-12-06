# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:52:55Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Iputils, BusyBox and Windows-pattern pings; rule 341 stays silent.

| | |
|---|---|
| Mission | file exfiltration in ICMP echo data with hping3, plus ordinary pings as benign |
| Standards | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) |
| Lab | `mmt-g2-341-icmp-exfil` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:52:54Z |
| Frames | 28 (ether, pcap) |
| Duration | 4.733531 seconds (first packet 2026-12-05 20:52:35.285605 UTC) |
| Size | 3408 bytes |
| SHA-256 | `ab141e401ccb5b1b27d5717b70d4ca3158f7f2424ca3469e10a412c1bf6d973b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"]
  end
  n0 -- "14 frames" --> n1
  n1 -- "14 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `f6:c8:dd:d8:5b:9b` | `generator` (built from `generator-image/`) | 14 | 14 | Docker, while the lab ran |
| Server | `172.28.0.1` | `ae:9d:0f:c2:94:7d` | `victim` (`debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e`) | 14 | 14 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** hping3 man page and datafiller.c: -E file fills the data of each packet from the file → hping3 -1 -E file -d 64

## What it contains

- **Protocol:** ICMP echo (IPv4)
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 341
- **Mission scope:** ICMP echo exfiltration (hping3) against a Linux host, for an mmt-security rule
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, attack-xfill.pcap, benign.pcap

### Exchange

28 of 28 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s ICMP Echo (ping) request  id=0x0004, seq=1/256, ttl=64
  p1-->>p0: [2] 0.000 s ICMP Echo (ping) reply    id=0x0004, seq=1/256, ttl=64 (r…
  p0->>p1: [3] 0.503 s ICMP Echo (ping) request  id=0x0004, seq=2/512, ttl=64
  p1-->>p0: [4] 0.503 s ICMP Echo (ping) reply    id=0x0004, seq=2/512, ttl=64 (r…
  p0->>p1: [5] 1.007 s ICMP Echo (ping) request  id=0x0004, seq=3/768, ttl=64
  p1-->>p0: [6] 1.007 s ICMP Echo (ping) reply    id=0x0004, seq=3/768, ttl=64 (r…
  p0->>p1: [7] 1.511 s ICMP Echo (ping) request  id=0x0004, seq=4/1024, ttl=64
  p1-->>p0: [8] 1.511 s ICMP Echo (ping) reply    id=0x0004, seq=4/1024, ttl=64 (…
  p0->>p1: [9] 1.513 s ICMP Echo (ping) request  id=0x0005, seq=1/256, ttl=64
  p1-->>p0: [10] 1.513 s ICMP Echo (ping) reply    id=0x0005, seq=1/256, ttl=64 (…
  p0->>p1: [11] 2.015 s ICMP Echo (ping) request  id=0x0005, seq=2/512, ttl=64
  p1-->>p0: [12] 2.015 s ICMP Echo (ping) reply    id=0x0005, seq=2/512, ttl=64 (…
  p0->>p1: [13] 2.519 s ICMP Echo (ping) request  id=0x0005, seq=3/768, ttl=64
  p1-->>p0: [14] 2.519 s ICMP Echo (ping) reply    id=0x0005, seq=3/768, ttl=64 (…
  p0->>p1: [15] 2.530 s ICMP Echo (ping) request  id=0x000b, seq=0/0, ttl=64
  p1-->>p0: [16] 2.530 s ICMP Echo (ping) reply    id=0x000b, seq=0/0, ttl=64 (re…
  p0->>p1: [17] 3.530 s ICMP Echo (ping) request  id=0x000b, seq=1/256, ttl=64
  p1-->>p0: [18] 3.530 s ICMP Echo (ping) reply    id=0x000b, seq=1/256, ttl=64 (…
  p0->>p1: [19] 4.530 s ICMP Echo (ping) request  id=0x000b, seq=2/512, ttl=64
  p1-->>p0: [20] 4.530 s ICMP Echo (ping) reply    id=0x000b, seq=2/512, ttl=64 (…
  p0->>p1: [21] 4.682 s ICMP Echo (ping) request  id=0x0001, seq=1/256, ttl=64
  p1-->>p0: [22] 4.682 s ICMP Echo (ping) reply    id=0x0001, seq=1/256, ttl=64 (…
  p0->>p1: [23] 4.698 s ICMP Echo (ping) request  id=0x0001, seq=2/512, ttl=64
  p1-->>p0: [24] 4.698 s ICMP Echo (ping) reply    id=0x0001, seq=2/512, ttl=64 (…
  p0->>p1: [25] 4.716 s ICMP Echo (ping) request  id=0x0001, seq=3/768, ttl=64
  p1-->>p0: [26] 4.716 s ICMP Echo (ping) reply    id=0x0001, seq=3/768, ttl=64 (…
  p0->>p1: [27] 4.734 s ICMP Echo (ping) request  id=0x0001, seq=4/1024, ttl=64
  p1-->>p0: [28] 4.734 s ICMP Echo (ping) reply    id=0x0001, seq=4/1024, ttl=64 …
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6"]
  y-axis "frames"
  bar [2, 0, 2, 0, 0, 2, 0, 4, 0, 0, 2, 0, 4, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ICMP" : 28
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:28 bytes:2936
  ip                                     frames:28 bytes:2936
    icmp                                 frames:28 bytes:2936
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                14 1468 bytes      14 1468 bytes      28 2936 bytes     0.000000000         4.7335
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x0004, seq=1/256, ttl=64
    2   0.000022   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x0004, seq=1/256, ttl=64 (request in 1)
    3   0.502965   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x0004, seq=2/512, ttl=64
    4   0.502982   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x0004, seq=2/512, ttl=64 (request in 3)
    5   1.006966   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x0004, seq=3/768, ttl=64
    6   1.006982   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x0004, seq=3/768, ttl=64 (request in 5)
    7   1.510964   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x0004, seq=4/1024, ttl=64
    8   1.510984   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x0004, seq=4/1024, ttl=64 (request in 7)
    9   1.512731   172.28.0.2 → 172.28.0.1   ICMP 162 Echo (ping) request  id=0x0005, seq=1/256, ttl=64
   10   1.512757   172.28.0.1 → 172.28.0.2   ICMP 162 Echo (ping) reply    id=0x0005, seq=1/256, ttl=64 (request in 9)
   11   2.014969   172.28.0.2 → 172.28.0.1   ICMP 162 Echo (ping) request  id=0x0005, seq=2/512, ttl=64
   12   2.014986   172.28.0.1 → 172.28.0.2   ICMP 162 Echo (ping) reply    id=0x0005, seq=2/512, ttl=64 (request in 11)
   13   2.518961   172.28.0.2 → 172.28.0.1   ICMP 162 Echo (ping) request  id=0x0005, seq=3/768, ttl=64
   14   2.518974   172.28.0.1 → 172.28.0.2   ICMP 162 Echo (ping) reply    id=0x0005, seq=3/768, ttl=64 (request in 13)
   15   2.530210   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x000b, seq=0/0, ttl=64
   16   2.530232   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x000b, seq=0/0, ttl=64 (request in 15)
   17   3.530287   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x000b, seq=1/256, ttl=64
   18   3.530302   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x000b, seq=1/256, ttl=64 (request in 17)
   19   4.530352   172.28.0.2 → 172.28.0.1   ICMP 98 Echo (ping) request  id=0x000b, seq=2/512, ttl=64
   20   4.530368   172.28.0.1 → 172.28.0.2   ICMP 98 Echo (ping) reply    id=0x000b, seq=2/512, ttl=64 (request in 19)
   21   4.682177   172.28.0.2 → 172.28.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=1/256, ttl=64
   22   4.682206   172.28.0.1 → 172.28.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=1/256, ttl=64 (request in 21)
   23   4.698415   172.28.0.2 → 172.28.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=2/512, ttl=64
   24   4.698436   172.28.0.1 → 172.28.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=2/512, ttl=64 (request in 23)
   25   4.716417   172.28.0.2 → 172.28.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=3/768, ttl=64
   26   4.716438   172.28.0.1 → 172.28.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=3/768, ttl=64 (request in 25)
   27   4.733513   172.28.0.2 → 172.28.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=4/1024, ttl=64
   28   4.733531   172.28.0.1 → 172.28.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=4/1024, ttl=64 (request in 27)
```

</details>

## Mechanism: ICMP echo exfiltration with hping3 (T1048.003)

**Who is who:** the exfiltrating host is the lab's `generator` service (hping3); the receiving host is the `victim` service (a Debian host whose kernel answers echo requests). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Compromised host (hping3)
  participant R as Receiver
  loop each 64-byte chunk of the file
    A->>R: ICMP echo request, data = next 64 bytes of the file
    R-->>A: echo reply (same data)
  end
```

hping3 in ICMP mode (-1) with -E <file> and -d <size> reads the next <size> bytes of the file into the data of each echo request (datafiller.c), so the file crosses the network in ping packets. Standard ping tools fill the data with a fixed pattern: iputils writes byte i at offset i after the timestamp (ping_common.c), BusyBox writes one pattern byte (default 0, ping.c), Windows sends "abcdefghijklmnopqrstuvwabcdefghi". A detector keys on echo data that matches none of those fills.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (ping, busybox ping, scapy)
  participant R as victim
  C->>R: 14 echo requests with standard fills
```

### References

- [T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [hping datafiller.c](https://github.com/antirez/hping/blob/master/datafiller.c)
- [iputils ping_common.c](https://github.com/iputils/iputils/blob/master/ping/ping_common.c)
- [BusyBox ping.c](https://github.com/mirror/busybox/blob/master/networking/ping.c)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "icmp.type == 8", "min": 14},
  {"filter": "icmp", "min": 1, "endpoints": 2},
  {"filter": "icmp.type == 8 && data.data contains \"abcdefghijklmnopqrstuvw\"", "min": 4, "claim": "Windows-pattern echo"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 28 frames (1..10000)
- PASS 'icmp.type == 8' matches 14 frame(s), expected 14..∞
- PASS 'icmp' matches 28 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'icmp.type == 8 && data.data contains "abcdefghijklmnopqrstuvw"' matches 7 frame(s), expected 4..∞ [claim: Windows-pattern echo]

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

- **Generator:** lab — real hping3 and real ping implementations (the Windows pattern is sent with scapy, labelled)
- **Server/client:** hping3 3.a2.ds2, iputils-ping 20221126, BusyBox 1.35, python3-scapy 2.5 (Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
| victim | `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sleep 600` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-mmt-g2-341-icmp-exfil-generator:latest` | `sha256:0008326b0c22` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `debian:12-slim` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `75dc7711438e7896…` | same |
| [`gen.sh`](../gen.sh) | `fef74e95e4f2aa59…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `ea649874daf12baf…` | same |
| [`generator-image/winping.py`](../generator-image/winping.py) | `6a0b24095c14f801…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
128 bytes from cyberlab-mmt-g2-341-icmp-exfil-victim-1.cyberlab-mmt-g2-341-icmp-exfil_lab (172.28.0.1): icmp_seq=1 ttl=64 time=0.054 ms
128 bytes from cyberlab-mmt-g2-341-icmp-exfil-victim-1.cyberlab-mmt-g2-341-icmp-exfil_lab (172.28.0.1): icmp_seq=2 ttl=64 time=0.043 ms
128 bytes from cyberlab-mmt-g2-341-icmp-exfil-victim-1.cyberlab-mmt-g2-341-icmp-exfil_lab (172.28.0.1): icmp_seq=3 ttl=64 time=0.034 ms

--- victim ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 1006ms
rtt min/avg/max/mdev = 0.034/0.043/0.054/0.008 ms
PING victim (172.28.0.1): 56 data bytes
64 bytes from 172.28.0.1: seq=0 ttl=64 time=0.068 ms
64 bytes from 172.28.0.1: seq=1 ttl=64 time=0.048 ms
64 bytes from 172.28.0.1: seq=2 ttl=64 time=0.052 ms

--- victim ping statistics ---
3 packets transmitted, 3 packets received, 0% packet loss
round-trip min/avg/max = 0.048/0.056/0.068 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-341-icmp-exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
