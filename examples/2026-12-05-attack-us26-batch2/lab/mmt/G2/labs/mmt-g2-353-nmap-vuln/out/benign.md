# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:52Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Browsing: 11 HTTP requests to port 80 with a Firefox User-Agent; rules 353 and 354 stay silent.

| | |
|---|---|
| Mission | nmap vulnerability scan (port scan, version detection, NSE vuln scripts) of a web server, plus normal browsing as benign |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Lab | `mmt-g2-353-nmap-vuln` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:44:47Z |
| Frames | 88 (ether, pcap) |
| Duration | 3.043159 seconds (first packet 2026-12-05 20:44:39.851682 UTC) |
| Size | 12978 bytes |
| SHA-256 | `e9d2bfa19fa61952e5d32c0ca185db7696083ced8e808ae190f0e85a55e45671` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.27.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "52 frames" --> n1
  n1 -- "36 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `ea:38:f1:c5:26:9c` | `generator` (built from `generator-image/`) | 52 | 36 | Docker, while the lab ran |
| Server | `172.27.0.1` | `1a:04:3e:46:88:fc` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 36 | 52 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Vulnerability Scanning (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap reference guide: -sS, -sV, --script vuln → one scan of the lab victim

## What it contains

- **Protocol:** TCP 1-1024, HTTP over TCP 80
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 353 (NSE/sV HTTP probe strings) and 354 (port scan)
- **Mission scope:** nmap vulnerability scanning against nginx, for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

28 of 88 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 46176 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.008 s TCP 46190 → 80 [SYN]
  p0->>p1: [16] 0.008 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [18] 0.008 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [23] 1.016 s TCP 46200 → 80 [SYN]
  p0->>p1: [26] 1.016 s HTTP GET / HTTP/1.1
  p1-->>p0: [28] 1.016 s TCP HTTP/1.1 200 OK
  p1-->>p0: [30] 1.016 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [35] 1.021 s TCP 46208 → 80 [SYN]
  p0->>p1: [38] 1.021 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [40] 1.021 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [45] 2.027 s TCP 46216 → 80 [SYN]
  p0->>p1: [48] 2.027 s HTTP GET / HTTP/1.1
  p1-->>p0: [50] 2.027 s TCP HTTP/1.1 200 OK
  p1-->>p0: [52] 2.027 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [57] 2.031 s TCP 46224 → 80 [SYN]
  p0->>p1: [60] 2.031 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [62] 2.031 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [67] 3.038 s TCP 54062 → 80 [SYN]
  p0->>p1: [70] 3.038 s HTTP HEAD / HTTP/1.1
  p1-->>p0: [72] 3.039 s HTTP HTTP/1.1 200 OK
  p0->>p1: [77] 3.043 s TCP 54076 → 80 [SYN]
  p0->>p1: [80] 3.043 s HTTP GET /50x.html HTTP/1.1
  p1-->>p0: [82] 3.043 s TCP HTTP/1.1 200 OK
  p1-->>p0: [84] 3.043 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 60 more frame(s) not drawn, 60 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [22, 0, 0, 0, 0, 22, 0, 0, 0, 0, 22, 0, 0, 0, 0, 22]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 72
  "HTTP" : 16
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:88 bytes:11546
  ip                                     frames:88 bytes:11546
    tcp                                  frames:88 bytes:11546
      http                               frames:16 bytes:5714
        data-text-lines                  frames:7 bytes:3728
          tcp.segments                   frames:4 bytes:2606
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                36 6896 bytes      52 4650 bytes      88 11 kB         0.000000000         3.0432
```

Packets (first 40 of 88) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 46176 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199788279 TSecr=0 WS=1024
    2   0.000016   172.27.0.1 → 172.27.0.2   TCP 74 80 → 46176 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272137291 TSecr=3199788279 WS=1024
    3   0.000027   172.27.0.2 → 172.27.0.1   TCP 66 46176 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199788279 TSecr=1272137291
    4   0.000058   172.27.0.2 → 172.27.0.1   HTTP 205 GET / HTTP/1.1 
    5   0.000062   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46176 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=1272137291 TSecr=3199788279
    6   0.000277   172.27.0.1 → 172.27.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000293   172.27.0.2 → 172.27.0.1   TCP 66 46176 → 80 [ACK] Seq=140 Ack=239 Win=64512 Len=0 TSval=3199788279 TSecr=1272137291
    8   0.000308   172.27.0.1 → 172.27.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000312   172.27.0.2 → 172.27.0.1   TCP 66 46176 → 80 [ACK] Seq=140 Ack=854 Win=64512 Len=0 TSval=3199788279 TSecr=1272137291
   10   0.000367   172.27.0.2 → 172.27.0.1   TCP 66 46176 → 80 [FIN, ACK] Seq=140 Ack=854 Win=64512 Len=0 TSval=3199788279 TSecr=1272137291
   11   0.000378   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46176 [FIN, ACK] Seq=854 Ack=141 Win=65536 Len=0 TSval=1272137291 TSecr=3199788279
   12   0.000387   172.27.0.2 → 172.27.0.1   TCP 66 46176 → 80 [ACK] Seq=141 Ack=855 Win=64512 Len=0 TSval=3199788279 TSecr=1272137291
   13   0.007696   172.27.0.2 → 172.27.0.1   TCP 74 46190 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199788286 TSecr=0 WS=1024
   14   0.007731   172.27.0.1 → 172.27.0.2   TCP 74 80 → 46190 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272137298 TSecr=3199788286 WS=1024
   15   0.007753   172.27.0.2 → 172.27.0.1   TCP 66 46190 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199788286 TSecr=1272137298
   16   0.007808   172.27.0.2 → 172.27.0.1   HTTP 216 GET /favicon.ico HTTP/1.1 
   17   0.007820   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46190 [ACK] Seq=1 Ack=151 Win=65536 Len=0 TSval=1272137298 TSecr=3199788286
   18   0.007928   172.27.0.1 → 172.27.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   19   0.007945   172.27.0.2 → 172.27.0.1   TCP 66 46190 → 80 [ACK] Seq=151 Ack=309 Win=64512 Len=0 TSval=3199788287 TSecr=1272137299
   20   0.008059   172.27.0.2 → 172.27.0.1   TCP 66 46190 → 80 [FIN, ACK] Seq=151 Ack=309 Win=64512 Len=0 TSval=3199788287 TSecr=1272137299
   21   0.008079   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46190 [FIN, ACK] Seq=309 Ack=152 Win=65536 Len=0 TSval=1272137299 TSecr=3199788287
   22   0.008088   172.27.0.2 → 172.27.0.1   TCP 66 46190 → 80 [ACK] Seq=152 Ack=310 Win=64512 Len=0 TSval=3199788287 TSecr=1272137299
   23   1.015930   172.27.0.2 → 172.27.0.1   TCP 74 46200 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199789295 TSecr=0 WS=1024
   24   1.015963   172.27.0.1 → 172.27.0.2   TCP 74 80 → 46200 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272138307 TSecr=3199789295 WS=1024
   25   1.015984   172.27.0.2 → 172.27.0.1   TCP 66 46200 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199789295 TSecr=1272138307
   26   1.016043   172.27.0.2 → 172.27.0.1   HTTP 205 GET / HTTP/1.1 
   27   1.016053   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46200 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=1272138307 TSecr=3199789295
   28   1.016145   172.27.0.1 → 172.27.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   29   1.016169   172.27.0.2 → 172.27.0.1   TCP 66 46200 → 80 [ACK] Seq=140 Ack=239 Win=64512 Len=0 TSval=3199789295 TSecr=1272138307
   30   1.016193   172.27.0.1 → 172.27.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   31   1.016197   172.27.0.2 → 172.27.0.1   TCP 66 46200 → 80 [ACK] Seq=140 Ack=854 Win=64512 Len=0 TSval=3199789295 TSecr=1272138307
   32   1.016295   172.27.0.2 → 172.27.0.1   TCP 66 46200 → 80 [FIN, ACK] Seq=140 Ack=854 Win=64512 Len=0 TSval=3199789295 TSecr=1272138307
   33   1.016313   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46200 [FIN, ACK] Seq=854 Ack=141 Win=65536 Len=0 TSval=1272138307 TSecr=3199789295
   34   1.016322   172.27.0.2 → 172.27.0.1   TCP 66 46200 → 80 [ACK] Seq=141 Ack=855 Win=64512 Len=0 TSval=3199789295 TSecr=1272138307
   35   1.020782   172.27.0.2 → 172.27.0.1   TCP 74 46208 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199789299 TSecr=0 WS=1024
   36   1.020799   172.27.0.1 → 172.27.0.2   TCP 74 80 → 46208 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272138311 TSecr=3199789299 WS=1024
   37   1.020809   172.27.0.2 → 172.27.0.1   TCP 66 46208 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199789299 TSecr=1272138311
   38   1.020834   172.27.0.2 → 172.27.0.1   HTTP 216 GET /favicon.ico HTTP/1.1 
   39   1.020836   172.27.0.1 → 172.27.0.2   TCP 66 80 → 46208 [ACK] Seq=1 Ack=151 Win=65536 Len=0 TSval=1272138311 TSecr=3199789299
   40   1.021011   172.27.0.1 → 172.27.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
… 48 more
```

</details>

## Mechanism: nmap vulnerability scan (T1595.002)

**Who is who:** the scanner is the lab's `generator` service (nmap 7.93); the victim is the `victim` service (nginx 1.27 on TCP 80). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant N as Scanner (nmap)
  participant V as Web server (nginx)
  N->>V: SYN to ports 1-1024
  V-->>N: RST (closed) or SYN-ACK (80)
  N->>V: -sV probes on 80: GET / HTTP/1.0, OPTIONS, GET /nice%20ports%2C/Tri%6Eity.txt%2ebak
  N->>V: NSE vuln scripts: GET /nmaplowercheck..., User-Agent Nmap Scripting Engine
  V-->>N: 200 / 404
```

A vulnerability scan first finds open ports, then identifies the software on each (version detection) and runs checks for known flaws. nmap's -sV sends fixed probe strings from nmap-service-probes (the FourOhFourRequest probe asks for /nice%20ports%2C/Tri%6Eity.txt%2ebak), and every NSE HTTP script uses nselib/http.lua, whose default User-Agent is "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" and whose 404 check asks for /nmaplowercheck<time>, /NmapUpperCheck<time> and /Nmap/folder/check<time>. A detector keys on those strings and on one source touching many ports in seconds.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (curl, Firefox UA)
  participant V as victim (nginx)
  C->>V: GET /, GET /favicon.ico x3, HEAD /, GET /50x.html
```

### References

- [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua)
- [nmap-service-probes](https://github.com/nmap/nmap/blob/master/nmap-service-probes)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 8},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.user_agent contains \"Nmap\"", "max": 0},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "max": 1, "claim": "one destination port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 88 frames (1..40000)
- PASS 'http.request' matches 8 frame(s), expected 8..∞
- PASS 'http' matches 16 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.user_agent contains "Nmap"' matches 0 frame(s), expected 0..0
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 8 frame(s) with 1 distinct tcp.dstport value(s), expected 0..1 [claim: one destination port]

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

- **Generator:** lab — real nmap against a real web server
- **Server/client:** nmap 7.93 (Debian 12 package) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-mmt-g2-353-nmap-vuln-generator:latest` | `sha256:0c31458646e0` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3bbbed3ec2c1f774…` | same |
| [`gen.sh`](../gen.sh) | `f39c4e4cd611e908…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `a0fe349f94b9814a…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-353-nmap-vuln`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
