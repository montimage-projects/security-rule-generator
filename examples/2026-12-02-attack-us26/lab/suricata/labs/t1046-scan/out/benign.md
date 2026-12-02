# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:17:40Z; regenerate with: cyberlab doc <lab> benign.pcap -->

20 HTTP GETs and 2 refused connections to a closed port; rules 1092001 and 1092002 stay silent.

| | |
|---|---|
| Mission | Traces of nmap network service discovery (raw SYN scan and connect scan) against one server, plus ordinary HTTP clients, for Suricata rules 1092001 and 1092002 |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `t1046-scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:17:39Z |
| Frames | 244 (ether, pcap) |
| Duration | 7.157725 seconds (first packet 2026-12-02 20:17:26.584309 UTC) |
| Size | 38804 bytes |
| SHA-256 | `cbb261b3061d492285cb2de4cf898feca3559f60bf9c91d5f4427196ddca2094` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "142 frames" --> n1
  n1 -- "102 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `16:3e:52:95:87:77` | `generator` (built from `generator-image/`) | 142 | 102 | Docker, while the lab ran |
| Server | `172.22.0.1` | `96:fe:a8:3a:af:a9` | `victim` (`nginx:1.27-alpine`) | 102 | 142 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 244 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 47286 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.309 s TCP 47290 → 80 [SYN]
  p0->>p1: [16] 0.309 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.309 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.309 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 0.619 s TCP 47296 → 80 [SYN]
  p0->>p1: [28] 0.620 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 0.620 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 0.620 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 0.927 s TCP 47298 → 80 [SYN]
  p0->>p1: [40] 0.927 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 0.928 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 0.928 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 1.234 s TCP 47308 → 80 [SYN]
  p0->>p1: [52] 1.234 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 1.235 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 1.235 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 1.541 s TCP 47324 → 80 [SYN]
  p0->>p1: [64] 1.541 s HTTP GET / HTTP/1.1
  p1-->>p0: [66] 1.541 s TCP HTTP/1.1 200 OK
  p1-->>p0: [68] 1.541 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [73] 1.846 s TCP 47332 → 80 [SYN]
  p0->>p1: [76] 1.846 s HTTP GET / HTTP/1.1
  p1-->>p0: [78] 1.847 s TCP HTTP/1.1 200 OK
  p1-->>p0: [80] 1.847 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [85] 2.154 s TCP 47340 → 80 [SYN]
  p0->>p1: [88] 2.154 s HTTP GET / HTTP/1.1
  Note over p0,p1: 214 more frame(s) not drawn, 160 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7"]
  y-axis "frames"
  bar [24, 24, 12, 24, 24, 12, 24, 12, 24, 24, 12, 24, 2, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 204
  "HTTP" : 40
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:244 bytes:34876
  ip                                     frames:244 bytes:34876
    tcp                                  frames:244 bytes:34876
      http                               frames:40 bytes:16340
        data-text-lines                  frames:20 bytes:13620
          tcp.segments                   frames:20 bytes:13620
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               102 23 kB         142 10 kB         244 34 kB         0.000000000         7.1577
```

Packets (first 40 of 244) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 47286 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759691982 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 74 80 → 47286 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076028621 TSecr=2759691982 WS=128
    3   0.000030   172.22.0.2 → 172.22.0.1   TCP 66 47286 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759691982 TSecr=4076028621
    4   0.000084   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
    5   0.000091   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47286 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4076028621 TSecr=2759691982
    6   0.000672   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000689   172.22.0.2 → 172.22.0.1   TCP 66 47286 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2759691983 TSecr=4076028622
    8   0.000790   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000800   172.22.0.2 → 172.22.0.1   TCP 66 47286 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759691983 TSecr=4076028622
   10   0.000937   172.22.0.2 → 172.22.0.1   TCP 66 47286 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759691983 TSecr=4076028622
   11   0.000961   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47286 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4076028622 TSecr=2759691983
   12   0.000978   172.22.0.2 → 172.22.0.1   TCP 66 47286 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2759691983 TSecr=4076028622
   13   0.308715   172.22.0.2 → 172.22.0.1   TCP 74 47290 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759692291 TSecr=0 WS=128
   14   0.308741   172.22.0.1 → 172.22.0.2   TCP 74 80 → 47290 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076028930 TSecr=2759692291 WS=128
   15   0.308764   172.22.0.2 → 172.22.0.1   TCP 66 47290 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759692291 TSecr=4076028930
   16   0.308839   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
   17   0.308851   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47290 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4076028930 TSecr=2759692291
   18   0.309005   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.309030   172.22.0.2 → 172.22.0.1   TCP 66 47290 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2759692291 TSecr=4076028930
   20   0.309059   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   0.309075   172.22.0.2 → 172.22.0.1   TCP 66 47290 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759692291 TSecr=4076028930
   22   0.309287   172.22.0.2 → 172.22.0.1   TCP 66 47290 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759692292 TSecr=4076028930
   23   0.309326   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47290 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4076028931 TSecr=2759692292
   24   0.309355   172.22.0.2 → 172.22.0.1   TCP 66 47290 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2759692292 TSecr=4076028931
   25   0.619381   172.22.0.2 → 172.22.0.1   TCP 74 47296 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759692602 TSecr=0 WS=128
   26   0.619412   172.22.0.1 → 172.22.0.2   TCP 74 80 → 47296 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076029241 TSecr=2759692602 WS=128
   27   0.619440   172.22.0.2 → 172.22.0.1   TCP 66 47296 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759692602 TSecr=4076029241
   28   0.619536   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1 
   29   0.619546   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47296 [ACK] Seq=1 Ack=71 Win=65152 Len=0 TSval=4076029241 TSecr=2759692602
   30   0.619762   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   0.619789   172.22.0.2 → 172.22.0.1   TCP 66 47296 → 80 [ACK] Seq=71 Ack=239 Win=64128 Len=0 TSval=2759692602 TSecr=4076029241
   32   0.619820   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   33   0.619832   172.22.0.2 → 172.22.0.1   TCP 66 47296 → 80 [ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759692602 TSecr=4076029241
   34   0.620082   172.22.0.2 → 172.22.0.1   TCP 66 47296 → 80 [FIN, ACK] Seq=71 Ack=854 Win=63616 Len=0 TSval=2759692602 TSecr=4076029241
   35   0.620139   172.22.0.1 → 172.22.0.2   TCP 66 80 → 47296 [FIN, ACK] Seq=854 Ack=72 Win=65152 Len=0 TSval=4076029242 TSecr=2759692602
   36   0.620170   172.22.0.2 → 172.22.0.1   TCP 66 47296 → 80 [ACK] Seq=72 Ack=855 Win=63616 Len=0 TSval=2759692603 TSecr=4076029242
   37   0.927311   172.22.0.2 → 172.22.0.1   TCP 74 47298 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759692910 TSecr=0 WS=128
   38   0.927332   172.22.0.1 → 172.22.0.2   TCP 74 80 → 47298 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076029549 TSecr=2759692910 WS=128
   39   0.927349   172.22.0.2 → 172.22.0.1   TCP 66 47298 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759692910 TSecr=4076029549
   40   0.927405   172.22.0.2 → 172.22.0.1   HTTP 136 GET / HTTP/1.1
… 204 more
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

20 curl GETs to port 80, then two refused connections to port 8080.

```mermaid
flowchart LR
  C[curl] -->|GET / x20| V[victim]
  C -->|2 SYN to 8080| V
  V -->|2 RST/ACK| C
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
  {"filter": "http.request", "min": 20},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.hdr_len == 24", "max": 0, "claim": "no nmap raw probe"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "min": 1, "max": 4, "claim": "a couple of refused connections, below the RST threshold"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "max": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 244 frames (1..10000)
- PASS 'http.request' matches 20 frame(s), expected 20..∞
- PASS 'http' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024 && tcp.hdr_len == 24' matches 0 frame(s), expected 0..0 [claim: no nmap raw probe]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 2 frame(s), expected 1..4 [claim: a couple of refused connections, below the RST threshold]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 22 frame(s) with 2 distinct tcp.dstport value(s), expected 0..2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rate rules (detection_filter) need real timing from the real nmap binary
- **Server/client:** victim nginx:1.27-alpine; generator alpine:3.20 + apk nmap, curl (built from generator-image/)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh victim benign` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-t1046-scan-generator:latest` | `sha256:01ad98d89894` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
200
200
200
200
200
200
200
200
200
200
200
200
200
200
200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1046-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
