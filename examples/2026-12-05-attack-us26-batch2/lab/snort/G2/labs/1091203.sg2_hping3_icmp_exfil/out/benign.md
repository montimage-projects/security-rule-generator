# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:34Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Iputils ping (56 and 1200 bytes), Windows-style 32-byte alphabet, BSD-style; rule 1091203 stays silent.

| | |
|---|---|
| Mission | File exfiltration in ICMP echo-request data with hping3 (attack) vs ordinary pings (benign), for a Snort 3 rule |
| Standards | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) |
| Lab | `1091203.sg2_hping3_icmp_exfil` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:33Z |
| Frames | 30 (ether, pcap) |
| Duration | 6.490269 seconds (first packet 2026-12-05 20:55:19.736676 UTC) |
| Size | 10116 bytes |
| SHA-256 | `bcce66770b6109a823071c3f2212117c9009cb92feeb92cd5a7975cac3e30464` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.29.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.29.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.29.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.29.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "15 frames" --> n1
  n1 -- "15 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.29.0.2` | `52:a6:c3:dc:37:0b` | `generator` (`snortg2/kali-tools:20261205`) | 15 | 15 | Docker, while the lab ran |
| Server | `172.29.0.1` | `b2:cb:d5:57:38:5b` | `victim` (`snortg2/kali-tools:20261205`) | 15 | 15 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** hping3(8) -1 (ICMP mode) -E <file> -d <size>: the data of each packet is read from the file → 12 echo requests of 500 bytes carrying a credential CSV

## What it contains

- **Protocol:** ICMP echo (IPv4)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** ICMP data exfiltration (T1048.003) with hping3; kernel echo responder
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 30 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.29.0.2
  participant p1 as Server<br/>172.29.0.1
  p0->>p1: [1] 0.000 s ICMP Echo (ping) request  id=0x0006, seq=1/256, ttl=64
  p1-->>p0: [2] 0.000 s ICMP Echo (ping) reply    id=0x0006, seq=1/256, ttl=64 (r…
  p0->>p1: [3] 0.509 s ICMP Echo (ping) request  id=0x0006, seq=2/512, ttl=64
  p1-->>p0: [4] 0.509 s ICMP Echo (ping) reply    id=0x0006, seq=2/512, ttl=64 (r…
  p0->>p1: [5] 1.012 s ICMP Echo (ping) request  id=0x0006, seq=3/768, ttl=64
  p1-->>p0: [6] 1.012 s ICMP Echo (ping) reply    id=0x0006, seq=3/768, ttl=64 (r…
  p0->>p1: [7] 1.516 s ICMP Echo (ping) request  id=0x0006, seq=4/1024, ttl=64
  p1-->>p0: [8] 1.516 s ICMP Echo (ping) reply    id=0x0006, seq=4/1024, ttl=64 (…
  p0->>p1: [9] 2.020 s ICMP Echo (ping) request  id=0x0006, seq=5/1280, ttl=64
  p1-->>p0: [10] 2.020 s ICMP Echo (ping) reply    id=0x0006, seq=5/1280, ttl=64 …
  p0->>p1: [11] 2.021 s ICMP Echo (ping) request  id=0x0007, seq=1/256, ttl=64
  p1-->>p0: [12] 2.021 s ICMP Echo (ping) reply    id=0x0007, seq=1/256, ttl=64 (…
  p0->>p1: [13] 2.524 s ICMP Echo (ping) request  id=0x0007, seq=2/512, ttl=64
  p1-->>p0: [14] 2.524 s ICMP Echo (ping) reply    id=0x0007, seq=2/512, ttl=64 (…
  p0->>p1: [15] 3.029 s ICMP Echo (ping) request  id=0x0007, seq=3/768, ttl=64
  p1-->>p0: [16] 3.029 s ICMP Echo (ping) reply    id=0x0007, seq=3/768, ttl=64 (…
  p0->>p1: [17] 3.387 s ICMP Echo (ping) request  id=0x0001, seq=100/25600, ttl=…
  p1-->>p0: [18] 3.387 s ICMP Echo (ping) reply    id=0x0001, seq=100/25600, ttl=…
  p0->>p1: [19] 3.909 s ICMP Echo (ping) request  id=0x0001, seq=101/25856, ttl=…
  p1-->>p0: [20] 3.910 s ICMP Echo (ping) reply    id=0x0001, seq=101/25856, ttl=…
  p0->>p1: [21] 4.425 s ICMP Echo (ping) request  id=0x0001, seq=102/26112, ttl=…
  p1-->>p0: [22] 4.425 s ICMP Echo (ping) reply    id=0x0001, seq=102/26112, ttl=…
  p0->>p1: [23] 4.939 s ICMP Echo (ping) request  id=0x0001, seq=103/26368, ttl=…
  p1-->>p0: [24] 4.939 s ICMP Echo (ping) reply    id=0x0001, seq=103/26368, ttl=…
  p0->>p1: [25] 5.458 s ICMP Echo (ping) request  id=0x0002, seq=0/0, ttl=64
  p1-->>p0: [26] 5.458 s ICMP Echo (ping) reply    id=0x0002, seq=0/0, ttl=64 (re…
  p0->>p1: [27] 5.976 s ICMP Echo (ping) request  id=0x0002, seq=1/256, ttl=64
  p1-->>p0: [28] 5.976 s ICMP Echo (ping) reply    id=0x0002, seq=1/256, ttl=64 (…
  p0->>p1: [29] 6.490 s ICMP Echo (ping) request  id=0x0002, seq=2/512, ttl=64
  p1-->>p0: [30] 6.490 s ICMP Echo (ping) reply    id=0x0002, seq=2/512, ttl=64 (…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [2, 2, 2, 2, 4, 2, 4, 2, 2, 2, 2, 2, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ICMP" : 30
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:30 bytes:9612
  ip                                     frames:30 bytes:9612
    icmp                                 frames:30 bytes:9612
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                15 4806 bytes      15 4806 bytes      30 9612 bytes     0.000000000         6.4903
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0006, seq=1/256, ttl=64
    2   0.000024   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0006, seq=1/256, ttl=64 (request in 1)
    3   0.508943   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0006, seq=2/512, ttl=64
    4   0.508969   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0006, seq=2/512, ttl=64 (request in 3)
    5   1.011900   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0006, seq=3/768, ttl=64
    6   1.011916   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0006, seq=3/768, ttl=64 (request in 5)
    7   1.515911   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0006, seq=4/1024, ttl=64
    8   1.515933   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0006, seq=4/1024, ttl=64 (request in 7)
    9   2.019899   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0006, seq=5/1280, ttl=64
   10   2.019915   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0006, seq=5/1280, ttl=64 (request in 9)
   11   2.021222   172.29.0.2 → 172.29.0.1   ICMP 1242 Echo (ping) request  id=0x0007, seq=1/256, ttl=64
   12   2.021235   172.29.0.1 → 172.29.0.2   ICMP 1242 Echo (ping) reply    id=0x0007, seq=1/256, ttl=64 (request in 11)
   13   2.523893   172.29.0.2 → 172.29.0.1   ICMP 1242 Echo (ping) request  id=0x0007, seq=2/512, ttl=64
   14   2.523913   172.29.0.1 → 172.29.0.2   ICMP 1242 Echo (ping) reply    id=0x0007, seq=2/512, ttl=64 (request in 13)
   15   3.028898   172.29.0.2 → 172.29.0.1   ICMP 1242 Echo (ping) request  id=0x0007, seq=3/768, ttl=64
   16   3.028918   172.29.0.1 → 172.29.0.2   ICMP 1242 Echo (ping) reply    id=0x0007, seq=3/768, ttl=64 (request in 15)
   17   3.387035   172.29.0.2 → 172.29.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=100/25600, ttl=64
   18   3.387074   172.29.0.1 → 172.29.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=100/25600, ttl=64 (request in 17)
   19   3.909467   172.29.0.2 → 172.29.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=101/25856, ttl=64
   20   3.909506   172.29.0.1 → 172.29.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=101/25856, ttl=64 (request in 19)
   21   4.425394   172.29.0.2 → 172.29.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=102/26112, ttl=64
   22   4.425425   172.29.0.1 → 172.29.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=102/26112, ttl=64 (request in 21)
   23   4.939312   172.29.0.2 → 172.29.0.1   ICMP 74 Echo (ping) request  id=0x0001, seq=103/26368, ttl=64
   24   4.939342   172.29.0.1 → 172.29.0.2   ICMP 74 Echo (ping) reply    id=0x0001, seq=103/26368, ttl=64 (request in 23)
   25   5.457616   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0002, seq=0/0, ttl=64
   26   5.457658   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0002, seq=0/0, ttl=64 (request in 25)
   27   5.976461   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0002, seq=1/256, ttl=64
   28   5.976490   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0002, seq=1/256, ttl=64 (request in 27)
   29   6.490236   172.29.0.2 → 172.29.0.1   ICMP 98 Echo (ping) request  id=0x0002, seq=2/512, ttl=64
   30   6.490269   172.29.0.1 → 172.29.0.2   ICMP 98 Echo (ping) reply    id=0x0002, seq=2/512, ttl=64 (request in 29)
```

</details>

## Mechanism: ICMP exfiltration with hping3 (T1048.003)

**Who is who:** `generator` = compromised host running hping3 3.0.0-alpha-2 (Kali), `victim` = the receiving host whose kernel answers echo (the attacker reads the data from a capture). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant H as hping3 -1 -E file -d 500
  participant R as receiver
  loop 12 packets, 0.5 s apart
    H->>R: ICMP echo request, data = next 500 bytes of the file
    R-->>H: echo reply (same data)
  end
```

A normal ping fills its data with a fixed pattern (Linux/BSD: timestamp then incrementing bytes; Windows: the alphabet). hping3 -E puts arbitrary file bytes there.

### In this trace

```mermaid
sequenceDiagram
  participant P as ping / scapy
  participant R as receiver
  P->>R: Linux 56/1200-byte, Windows 32-byte, BSD pings
  R-->>P: replies
```

### References

- [MITRE ATT&CK T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [hping3 manual](https://linux.die.net/man/8/hping3)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "icmp.type == 8", "min": 15, "claim": "Linux, Windows-style and BSD-style pings"},
  {"filter": "icmp.type == 0", "min": 8},
  {"filter": "data.data contains \"Passw0rd\"", "max": 0},
  {"filter": "icmp", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 30 frames (1..2000)
- PASS 'icmp.type == 8' matches 15 frame(s), expected 15..∞ [claim: Linux, Windows-style and BSD-style pings]
- PASS 'icmp.type == 0' matches 15 frame(s), expected 8..∞
- PASS 'data.data contains "Passw0rd"' matches 0 frame(s), expected 0..0
- PASS 'icmp' matches 30 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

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
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap icmp` (network of `service:victim`) |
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
| [`docker-compose.yml`](../docker-compose.yml) | `eda361ac6abd3c7c…` | same |
| [`gen.sh`](../gen.sh) | `76b9a4bfdc284e3d…` | same |
| [`victim.sh`](../victim.sh) | `4730dc31a6086990…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
64 bytes from 172.29.0.1: icmp_seq=3 ttl=64 time=0.040 ms
64 bytes from 172.29.0.1: icmp_seq=4 ttl=64 time=0.057 ms
64 bytes from 172.29.0.1: icmp_seq=5 ttl=64 time=0.048 ms

--- 172.29.0.1 ping statistics ---
5 packets transmitted, 5 received, 0% packet loss, time 2020ms
rtt min/avg/max/mdev = 0.040/0.062/0.103/0.021 ms
PING 172.29.0.1 (172.29.0.1) 1200(1228) bytes of data.
1208 bytes from 172.29.0.1: icmp_seq=1 ttl=64 time=0.034 ms
1208 bytes from 172.29.0.1: icmp_seq=2 ttl=64 time=0.047 ms
1208 bytes from 172.29.0.1: icmp_seq=3 ttl=64 time=0.051 ms

--- 172.29.0.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 1008ms
rtt min/avg/max/mdev = 0.034/0.044/0.051/0.007 ms
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091203.sg2_hping3_icmp_exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
