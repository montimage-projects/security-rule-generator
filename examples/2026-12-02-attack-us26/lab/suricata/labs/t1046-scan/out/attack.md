# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:17:07Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap -sS of the top 1000 ports: about 1000 raw SYN probes (window 1024, MSS-only option), RST/ACK from closed ports; rule 1092001 (>=10 nmap raw SYNs in 5 s by_src) fires; rule 1092002 (>=20 RST/ACK in 5 s to one host) fires.

| | |
|---|---|
| Mission | Traces of nmap network service discovery (raw SYN scan and connect scan) against one server, plus ordinary HTTP clients, for Suricata rules 1092001 and 1092002 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `t1046-scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:17:06Z |
| Frames | 2001 (ether, pcap) |
| Duration | 0.008079 seconds (first packet 2026-12-02 20:17:01.375948 UTC) |
| Size | 144098 bytes |
| SHA-256 | `afa5bacbcfb347e607391b80cff0e36e9d56db693ec053740f66240e6a0c7160` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "1001 frames" --> n1
  n1 -- "1000 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `de:a1:9f:bd:48:27` | `generator` (built from `generator-image/`) | 1001 | 1000 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `3a:3b:ea:10:fa:ab` | `victim` (`nginx:1.27-alpine`) | 1000 | 1001 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (https://attack.mitre.org/techniques/T1046/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (https://capec.mitre.org/data/definitions/300.html, mapped to T1046 in the MITRE CAPEC STIX bundle) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap source: tcpip.cc build_tcp_raw (window 1024 when none given), nmap.h TCP_SYN_PROBE_OPTIONS (MSS 1460 only) and scan_engine_raw.cc (SYN probes carry those options) → the lab runs the real nmap binary with -sS and -sT

## What it contains

- **Protocol:** TCP, ports 1-1024 and nmap top-1000; HTTP over TCP 80 for the benign client
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** TCP port scanning (nmap -sS / -sT) against an nginx server, for Suricata scan rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-connect.pcap, benign.pcap

### Exchange

30 of 2001 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 33404 → 8888 [SYN]
  p1-->>p0: [2] 0.000 s TCP 8888 → 33404 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 33404 → 110 [SYN]
  p1-->>p0: [4] 0.000 s TCP 110 → 33404 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 33404 → 143 [SYN]
  p1-->>p0: [6] 0.000 s TCP 143 → 33404 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 33404 → 3306 [SYN]
  p1-->>p0: [8] 0.000 s TCP 3306 → 33404 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 33404 → 993 [SYN]
  p1-->>p0: [10] 0.000 s TCP 993 → 33404 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 33404 → 8080 [SYN]
  p1-->>p0: [12] 0.000 s TCP 8080 → 33404 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 33404 → 113 [SYN]
  p1-->>p0: [14] 0.000 s TCP 113 → 33404 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 33404 → 443 [SYN]
  p1-->>p0: [16] 0.000 s TCP 443 → 33404 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 33404 → 1723 [SYN]
  p1-->>p0: [18] 0.000 s TCP 1723 → 33404 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 33404 → 80 [SYN]
  p1-->>p0: [20] 0.000 s TCP 80 → 33404 [SYN, ACK]
  p0->>p1: [21] 0.000 s TCP 33404 → 80 [RST]
  p0->>p1: [22] 0.000 s TCP 33404 → 23 [SYN]
  p1-->>p0: [23] 0.000 s TCP 23 → 33404 [RST, ACK]
  p0->>p1: [24] 0.000 s TCP 33404 → 22 [SYN]
  p1-->>p0: [25] 0.000 s TCP 22 → 33404 [RST, ACK]
  p0->>p1: [26] 0.000 s TCP 33404 → 587 [SYN]
  p1-->>p0: [27] 0.000 s TCP 587 → 33404 [RST, ACK]
  p0->>p1: [28] 0.000 s TCP 33404 → 25 [SYN]
  p1-->>p0: [29] 0.000 s TCP 25 → 33404 [RST, ACK]
  p0->>p1: [30] 0.000 s TCP 33404 → 53 [SYN]
  Note over p0,p1: 1971 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008"]
  y-axis "frames"
  bar [227, 230, 258, 240, 262, 249, 263, 247, 25]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2001
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2001 bytes:112058
  ip                                     frames:2001 bytes:112058
    tcp                                  frames:2001 bytes:112058
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1000 54 kB        1001 58 kB        2001 112 kB        0.000000000         0.0081
```

Packets (first 40 of 2001) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 8888 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000012   172.22.0.1 → 172.22.0.2   TCP 54 8888 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000021   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000024   172.22.0.1 → 172.22.0.2   TCP 54 110 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000030   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000032   172.22.0.1 → 172.22.0.2   TCP 54 143 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000037   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 3306 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    8   0.000040   172.22.0.1 → 172.22.0.2   TCP 54 3306 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000045   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   10   0.000047   172.22.0.1 → 172.22.0.2   TCP 54 993 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000052   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 8080 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   12   0.000054   172.22.0.1 → 172.22.0.2   TCP 54 8080 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000059   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   14   0.000061   172.22.0.1 → 172.22.0.2   TCP 54 113 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000065   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   16   0.000068   172.22.0.1 → 172.22.0.2   TCP 54 443 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000072   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 1723 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   18   0.000075   172.22.0.1 → 172.22.0.2   TCP 54 1723 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000079   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   20   0.000087   172.22.0.1 → 172.22.0.2   TCP 58 80 → 33404 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   21   0.000091   172.22.0.2 → 172.22.0.1   TCP 54 33404 → 80 [RST] Seq=1 Win=0 Len=0
   22   0.000114   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   23   0.000117   172.22.0.1 → 172.22.0.2   TCP 54 23 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   24   0.000122   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   25   0.000125   172.22.0.1 → 172.22.0.2   TCP 54 22 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   26   0.000131   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   27   0.000134   172.22.0.1 → 172.22.0.2   TCP 54 587 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   28   0.000139   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   29   0.000142   172.22.0.1 → 172.22.0.2   TCP 54 25 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   30   0.000147   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   31   0.000150   172.22.0.1 → 172.22.0.2   TCP 54 53 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   32   0.000155   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   33   0.000158   172.22.0.1 → 172.22.0.2   TCP 54 135 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000163   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   35   0.000165   172.22.0.1 → 172.22.0.2   TCP 54 21 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000170   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000173   172.22.0.1 → 172.22.0.2   TCP 54 199 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000178   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000180   172.22.0.1 → 172.22.0.2   TCP 54 111 → 33404 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000185   172.22.0.2 → 172.22.0.1   TCP 58 33404 → 1720 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 1961 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the scanner (nmap)
- victim: nginx web server, port 80 open, every other port closed

The scanner sends a TCP SYN to each port. An open port answers SYN/ACK, a closed port RST/ACK. With -sS nmap builds the SYN itself (raw socket): window 1024, a single MSS 1460 option. With -sT the kernel connects, so the SYN looks like any client SYN.

```mermaid
sequenceDiagram
  participant G as generator (nmap)
  participant V as victim (nginx)
  G->>V: SYN port p (x1000)
  V-->>G: RST/ACK (closed)
  V-->>G: SYN/ACK (port 80 open)
  G->>V: RST (-sS) or ACK then RST (-sT)
```

### In this trace

nmap -sS -Pn -n -T4 --top-ports 1000.

```mermaid
flowchart LR
  N[nmap -sS] -->|1000 raw SYN, win 1024, MSS only| V[victim]
  V -->|RST/ACK closed ports| N
```

### References

- T1046 Network Service Discovery: https://attack.mitre.org/techniques/T1046/
- CAPEC-300 Port Scanning: https://capec.mitre.org/data/definitions/300.html
- nmap tcpip.cc (default window 1024): https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc
- nmap nmap.h (TCP_SYN_PROBE_OPTIONS): https://raw.githubusercontent.com/nmap/nmap/master/nmap.h

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.option_len == 4 && tcp.hdr_len == 24", "min": 900, "claim": "nmap raw SYN probes: window 1024, one MSS option, 24-byte TCP header (tcpip.cc, nmap.h)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 900, "claim": "about 1000 different destination ports"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "min": 900, "claim": "RST/ACK from every closed port"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 1", "min": 1, "claim": "SYN/ACK from the open port 80"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2001 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.option_len == 4 && tcp.hdr_len == 24' matches 1000 frame(s), expected 900..∞ [claim: nmap raw SYN probes: window 1024, one MSS option, 24-byte TCP header (tcpip.cc, nmap.h)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1000 frame(s) with 1000 distinct tcp.dstport value(s), expected 900..∞ [claim: about 1000 different destination ports]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 999 frame(s), expected 900..∞ [claim: RST/ACK from every closed port]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 1' matches 1 frame(s), expected 1..∞ [claim: SYN/ACK from the open port 80]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rate rules (detection_filter) need real timing from the real nmap binary
- **Server/client:** victim nginx:1.27-alpine; generator alpine:3.20 + apk nmap, curl (built from generator-image/)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh victim attack` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-t1046-scan-generator:latest` | `sha256:498ffa743cc5` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `dd997d7696883015…` | same |
| [`scan.sh`](../scan.sh) | `1656098547424826…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `c6e822637edd053c…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-02 20:17 UTC
Nmap scan report for victim (172.22.0.1)
Host is up (0.0000040s latency).
Not shown: 999 closed tcp ports (reset)
PORT   STATE SERVICE
80/tcp open  http
MAC Address: 3A:3B:EA:10:FA:AB (Unknown)

Nmap done: 1 IP address (1 host up) scanned in 0.14 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1046-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
