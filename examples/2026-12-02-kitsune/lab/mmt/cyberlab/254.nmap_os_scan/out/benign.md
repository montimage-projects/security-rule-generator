# benign.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T13:51:31Z; regenerate with: cyberlab doc <lab> benign.pcap -->

5 HTTP GETs to the same server; rule 254 stays silent.

| | |
|---|---|
| Mission | real nmap -O OS-detection probes against one web server, and plain HTTP traffic to the same server, for MMT rule 254 |
| Lab | `254.nmap_os_scan` |
| Origin | **lab capture** |
| Created | 2026-12-02T13:51:30Z |
| Frames | 62 (ether, pcap) |
| Duration | 2.022923 seconds (first packet 2026-12-02 13:51:22.827755 UTC) |
| Size | 9838 bytes |
| SHA-256 | `38eccc1673581bece3349b20fbaf1a412f9d5e2ec754df80d27d3044d9405ae5` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "34 frames" --> n1
  n1 -- "28 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `e6:f6:8e:db:3c:2d` | `generator` (built from `generator-image/`) | 34 | 28 | Docker, while the lab ran |
| Server | `172.22.0.1` | `8e:2d:b3:95:1f:a3` | `victim` (`nginx:1.27-alpine`) | 28 | 34 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TCP (ports 22, 80, 443, 8080), UDP and ICMP probes from nmap -O
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 254, probe_attrs.sh on tcp.flags tcp.window
- **Mission scope:** nmap OS detection (TCP/UDP/ICMP probes of nmap -O) against an nginx victim, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune OS Scan rule 254 needs nmap -O traces → attack.pcap, benign.pcap

### Exchange

20 of 62 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 50872 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.010 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.010 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [14] 0.513 s TCP 49804 → 80 [SYN]
  p0->>p1: [17] 0.513 s HTTP GET / HTTP/1.1
  p1-->>p0: [19] 0.513 s TCP HTTP/1.1 200 OK
  p1-->>p0: [21] 0.513 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [26] 1.015 s TCP 49820 → 80 [SYN]
  p0->>p1: [29] 1.015 s HTTP GET / HTTP/1.1
  p1-->>p0: [31] 1.015 s TCP HTTP/1.1 200 OK
  p1-->>p0: [33] 1.016 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [38] 1.518 s TCP 49824 → 80 [SYN]
  p0->>p1: [41] 1.518 s HTTP GET / HTTP/1.1
  p1-->>p0: [43] 1.518 s TCP HTTP/1.1 200 OK
  p1-->>p0: [45] 1.518 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [50] 2.022 s TCP 49830 → 80 [SYN]
  p0->>p1: [53] 2.022 s HTTP GET / HTTP/1.1
  p1-->>p0: [55] 2.023 s TCP HTTP/1.1 200 OK
  p1-->>p0: [57] 2.023 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 42 more frame(s) not drawn, 42 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [13, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 52
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:62 bytes:8822
  ip                                     frames:62 bytes:8822
    tcp                                  frames:62 bytes:8822
      http                               frames:10 bytes:4145
        data-text-lines                  frames:5 bytes:3405
          tcp.segments                   frames:5 bytes:3405
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                28 6128 bytes      34 2694 bytes      62 8822 bytes     0.000000000         2.0229
```

Packets (first 40 of 62) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 50872 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736528226 TSecr=0 WS=128
    2   0.000031   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50872 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052864865 TSecr=2736528226 WS=128
    3   0.000059   172.22.0.2 → 172.22.0.1   TCP 66 50872 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736528226 TSecr=4052864865
    4   0.000160   172.22.0.2 → 172.22.0.1   HTTP 148 GET / HTTP/1.1 
    5   0.000171   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50872 [ACK] Seq=1 Ack=83 Win=65152 Len=0 TSval=4052864865 TSecr=2736528226
    6   0.009567   172.22.0.1 → 172.22.0.2   TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.009651   172.22.0.2 → 172.22.0.1   TCP 66 50872 → 80 [ACK] Seq=83 Ack=234 Win=64128 Len=0 TSval=2736528235 TSecr=4052864874
    8   0.009750   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.009776   172.22.0.2 → 172.22.0.1   TCP 66 50872 → 80 [ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736528236 TSecr=4052864875
   10   0.009872   172.22.0.2 → 172.22.0.1   TCP 66 50872 → 80 [FIN, ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736528236 TSecr=4052864875
   11   0.009880   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50872 [FIN, ACK] Seq=849 Ack=83 Win=65152 Len=0 TSval=4052864875 TSecr=2736528236
   12   0.009906   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50872 [ACK] Seq=850 Ack=84 Win=65152 Len=0 TSval=4052864875 TSecr=2736528236
   13   0.009910   172.22.0.2 → 172.22.0.1   TCP 66 50872 → 80 [ACK] Seq=84 Ack=850 Win=63616 Len=0 TSval=2736528236 TSecr=4052864875
   14   0.512925   172.22.0.2 → 172.22.0.1   TCP 74 49804 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736528739 TSecr=0 WS=128
   15   0.512950   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49804 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052865378 TSecr=2736528739 WS=128
   16   0.512971   172.22.0.2 → 172.22.0.1   TCP 66 49804 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736528739 TSecr=4052865378
   17   0.513029   172.22.0.2 → 172.22.0.1   HTTP 148 GET / HTTP/1.1 
   18   0.513035   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49804 [ACK] Seq=1 Ack=83 Win=65152 Len=0 TSval=4052865378 TSecr=2736528739
   19   0.513226   172.22.0.1 → 172.22.0.2   TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   20   0.513244   172.22.0.2 → 172.22.0.1   TCP 66 49804 → 80 [ACK] Seq=83 Ack=234 Win=64128 Len=0 TSval=2736528739 TSecr=4052865378
   21   0.513270   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   22   0.513279   172.22.0.2 → 172.22.0.1   TCP 66 49804 → 80 [ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736528739 TSecr=4052865378
   23   0.513298   172.22.0.2 → 172.22.0.1   TCP 66 49804 → 80 [FIN, ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736528739 TSecr=4052865378
   24   0.513317   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49804 [FIN, ACK] Seq=849 Ack=84 Win=65152 Len=0 TSval=4052865378 TSecr=2736528739
   25   0.513334   172.22.0.2 → 172.22.0.1   TCP 66 49804 → 80 [ACK] Seq=84 Ack=850 Win=63616 Len=0 TSval=2736528739 TSecr=4052865378
   26   1.015242   172.22.0.2 → 172.22.0.1   TCP 74 49820 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736529241 TSecr=0 WS=128
   27   1.015259   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49820 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052865880 TSecr=2736529241 WS=128
   28   1.015274   172.22.0.2 → 172.22.0.1   TCP 66 49820 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736529241 TSecr=4052865880
   29   1.015317   172.22.0.2 → 172.22.0.1   HTTP 148 GET / HTTP/1.1 
   30   1.015322   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49820 [ACK] Seq=1 Ack=83 Win=65152 Len=0 TSval=4052865880 TSecr=2736529241
   31   1.015486   172.22.0.1 → 172.22.0.2   TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   32   1.015505   172.22.0.2 → 172.22.0.1   TCP 66 49820 → 80 [ACK] Seq=83 Ack=234 Win=64128 Len=0 TSval=2736529241 TSecr=4052865880
   33   1.015525   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   34   1.015533   172.22.0.2 → 172.22.0.1   TCP 66 49820 → 80 [ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736529241 TSecr=4052865880
   35   1.015545   172.22.0.2 → 172.22.0.1   TCP 66 49820 → 80 [FIN, ACK] Seq=83 Ack=849 Win=63616 Len=0 TSval=2736529241 TSecr=4052865880
   36   1.015563   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49820 [FIN, ACK] Seq=849 Ack=84 Win=65152 Len=0 TSval=4052865880 TSecr=2736529241
   37   1.015578   172.22.0.2 → 172.22.0.1   TCP 66 49820 → 80 [ACK] Seq=84 Ack=850 Win=63616 Len=0 TSval=2736529241 TSecr=4052865880
   38   1.517592   172.22.0.2 → 172.22.0.1   TCP 74 49824 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2736529743 TSecr=0 WS=128
   39   1.517617   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49824 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4052866382 TSecr=2736529743 WS=128
   40   1.517638   172.22.0.2 → 172.22.0.1   TCP 66 49824 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2736529743 TSecr=4052866382
… 22 more
```

</details>

## Mechanism: nmap OS detection (-O)

**Who is who:** the attacker is the lab's `generator` service (nmap on Alpine); the victim is the `victim` service (nginx, port 80 open, 22/443/8080 closed). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap -O)
  participant V as Victim (nginx)
  A->>V: SYN scan of the 4 ports (find one open, one closed)
  A->>V: SEQ probes: 6 SYNs, windows 1/63/4/4/16/512, TSval 0xFFFFFFFF
  A->>V: ECN probe: SYN+ECE+CWR, window 3
  A->>V: T2-T4 to the open port (no flags / SYN+FIN+PSH+URG / ACK)
  A->>V: T5-T7 to a closed port (SYN win 31337 / ACK / FIN+PSH+URG win 65535)
  A->>V: U1 (UDP to a closed port), IE (2 ICMP echo)
  V-->>A: replies whose fields nmap compares with its fingerprint database
```

nmap guesses the operating system by sending about 16 crafted probes and comparing the replies with its database. Several probes use flag combinations and window sizes that no normal TCP stack sends (SYN with FIN, window 31337), which is what a detector keys on.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator, wget)
  participant V as Victim (nginx)
  loop 5 times
    C->>V: GET / (normal handshake)
    V-->>C: 200 OK
  end
```

### References

- https://nmap.org/book/osdetect-methods.html

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 5},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags == 0x02b || tcp.flags == 0x029 || tcp.window_size_value == 31337", "max": 0, "claim": "no OS-detection probe"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 62 frames (1..10000)
- PASS 'http.request' matches 5 frame(s), expected 5..∞
- PASS 'http' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags == 0x02b || tcp.flags == 0x029 || tcp.window_size_value == 31337' matches 0 frame(s), expected 0..0 [claim: no OS-detection probe]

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

- **Generator:** lab — the rule keys on the exact probe set a real nmap emits; crafting it from the documentation could be wrong
- **Server/client:** nginx:1.27-alpine victim; alpine:3.20 + apk nmap generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or udp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-254nmap_os_scan-generator:latest` | `sha256:3390ad463fb1` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `240d624baee63f85…` | same |
| [`gen.sh`](../gen.sh) | `6f3cfda9392ead3d…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `61eac4be93834f26…` | same |

Generator output (last 5 lines of [`benign.generator.log`](benign.generator.log)):

```text
GET 1 ok
GET 2 ok
GET 3 ok
GET 4 ok
GET 5 ok
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`254.nmap_os_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
