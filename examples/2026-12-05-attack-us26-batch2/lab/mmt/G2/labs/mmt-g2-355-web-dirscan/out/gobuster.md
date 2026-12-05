# gobuster.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:18Z; regenerate with: cyberlab doc <lab> gobuster.pcap -->

Gobuster dir: 959 GETs with User-Agent gobuster/<version>; rules 355 and 356 fire.

| | |
|---|---|
| Mission | web content discovery (wordlist scanning) with dirb and gobuster against a web server, plus browsing as benign |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `mmt-g2-355-web-dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:17Z |
| Frames | 2018 (ether, pcap) |
| Duration | 0.018124 seconds (first packet 2026-12-05 20:45:12.988825 UTC) |
| Size | 545704 bytes |
| SHA-256 | `294b8148eecdebc8f703f32082cc40286072b6fdd4add68d141bc1e3368d36be` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "1021 frames" --> n1
  n1 -- "997 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `32:19:95:58:dd:bb` | `generator` (built from `generator-image/`) | 1021 | 997 | Docker, while the lab ran |
| Server | `172.28.0.1` | `ca:73:51:c3:3d:66` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 997 | 1021 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Wordlist Scanning (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1595.003 names Dirb and GoBuster with wordlists → each tool run once with dirb's small.txt

## What it contains

- **Protocol:** HTTP over TCP 80
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 355 (404 burst) and 356 (gobuster User-Agent)
- **Mission scope:** HTTP wordlist scanning (dirb, gobuster) against nginx, for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → dirb.pcap, gobuster.pcap, benign.pcap

### Exchange

30 of 2018 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 42146 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [10] 0.001 s HTTP GET /7fb80c58-0ad8-4345-9f94-b6e4c96cddd4 HTTP/1.1
  p1-->>p0: [11] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [12] 0.001 s HTTP GET /123 HTTP/1.1
  p1-->>p0: [13] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [14] 0.001 s HTTP GET /03 HTTP/1.1
  p1-->>p0: [15] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [16] 0.001 s HTTP GET /1 HTTP/1.1
  p1-->>p0: [17] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [18] 0.001 s TCP 42148 → 80 [SYN]
  p0->>p1: [19] 0.001 s TCP 42178 → 80 [SYN]
  p0->>p1: [20] 0.001 s TCP 42150 → 80 [SYN]
  p0->>p1: [21] 0.001 s TCP 42158 → 80 [SYN]
  p0->>p1: [30] 0.001 s TCP 42192 → 80 [SYN]
  p0->>p1: [31] 0.001 s TCP 42206 → 80 [SYN]
  p0->>p1: [34] 0.002 s TCP 42210 → 80 [SYN]
  p0->>p1: [37] 0.002 s HTTP GET /10 HTTP/1.1
  p0->>p1: [40] 0.002 s TCP 42226 → 80 [SYN]
  p0->>p1: [44] 0.002 s TCP 42238 → 80 [SYN]
  p1-->>p0: [47] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [50] 0.002 s HTTP GET /02 HTTP/1.1
  p0->>p1: [51] 0.002 s HTTP GET /1000 HTTP/1.1
  p0->>p1: [55] 0.002 s HTTP GET /100 HTTP/1.1
  p0->>p1: [56] 0.002 s HTTP GET /01 HTTP/1.1
  p0->>p1: [58] 0.002 s HTTP GET /00 HTTP/1.1
  p0->>p1: [60] 0.002 s HTTP GET /2 HTTP/1.1
  p1-->>p0: [63] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  Note over p0,p1: 1988 more frame(s) not drawn, 83 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018"]
  y-axis "frames"
  bar [11, 118, 124, 81, 174, 197, 122, 5, 85, 160, 177, 181, 12, 101, 192, 199, 46, 12, 21]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 1922
  "TCP" : 96
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2018 bytes:513392
  ip                                     frames:2018 bytes:513392
    tcp                                  frames:2018 bytes:513392
      http                               frames:1922 bytes:506626
        data-text-lines                  frames:961 bytes:359721
          tcp.segments                   frames:1 bytes:681
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1               997 362 kB       1021 150 kB       2018 513 kB        0.000000000         0.0181
```

Packets (first 40 of 2018) (`tshark -n -r gobuster.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 42146 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690472 TSecr=0 WS=1024
    2   0.000031   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42146 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840136 TSecr=706690472 WS=1024
    3   0.000048   172.28.0.2 → 172.28.0.1   TCP 66 42146 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690472 TSecr=4290840136
    4   0.000361   172.28.0.2 → 172.28.0.1   HTTP 147 GET / HTTP/1.1 
    5   0.000376   172.28.0.1 → 172.28.0.2   TCP 66 80 → 42146 [ACK] Seq=1 Ack=82 Win=65536 Len=0 TSval=4290840136 TSecr=706690472
    6   0.000493   172.28.0.1 → 172.28.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000512   172.28.0.2 → 172.28.0.1   TCP 66 42146 → 80 [ACK] Seq=82 Ack=239 Win=64512 Len=0 TSval=706690472 TSecr=4290840136
    8   0.000524   172.28.0.1 → 172.28.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000550   172.28.0.2 → 172.28.0.1   TCP 66 42146 → 80 [ACK] Seq=82 Ack=854 Win=64512 Len=0 TSval=706690472 TSecr=4290840136
   10   0.000821   172.28.0.2 → 172.28.0.1   HTTP 183 GET /7fb80c58-0ad8-4345-9f94-b6e4c96cddd4 HTTP/1.1 
   11   0.000862   172.28.0.1 → 172.28.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   12   0.001113   172.28.0.2 → 172.28.0.1   HTTP 150 GET /123 HTTP/1.1 
   13   0.001130   172.28.0.1 → 172.28.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   14   0.001220   172.28.0.2 → 172.28.0.1   HTTP 149 GET /03 HTTP/1.1 
   15   0.001235   172.28.0.1 → 172.28.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   16   0.001414   172.28.0.2 → 172.28.0.1   HTTP 148 GET /1 HTTP/1.1 
   17   0.001431   172.28.0.1 → 172.28.0.2   HTTP 374 HTTP/1.1 404 Not Found  (text/html)
   18   0.001447   172.28.0.2 → 172.28.0.1   TCP 74 42148 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   19   0.001449   172.28.0.2 → 172.28.0.1   TCP 74 42178 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   20   0.001450   172.28.0.2 → 172.28.0.1   TCP 74 42150 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   21   0.001451   172.28.0.2 → 172.28.0.1   TCP 74 42158 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   22   0.001458   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42178 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   23   0.001458   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42148 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   24   0.001458   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42150 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   25   0.001461   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42158 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   26   0.001465   172.28.0.2 → 172.28.0.1   TCP 66 42148 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   27   0.001465   172.28.0.2 → 172.28.0.1   TCP 66 42178 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   28   0.001466   172.28.0.2 → 172.28.0.1   TCP 66 42150 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   29   0.001469   172.28.0.2 → 172.28.0.1   TCP 66 42158 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   30   0.001492   172.28.0.2 → 172.28.0.1   TCP 74 42192 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   31   0.001493   172.28.0.2 → 172.28.0.1   TCP 74 42206 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   32   0.001498   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42206 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   33   0.001502   172.28.0.2 → 172.28.0.1   TCP 66 42206 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   34   0.001503   172.28.0.2 → 172.28.0.1   TCP 74 42210 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
   35   0.001506   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42210 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   36   0.001510   172.28.0.2 → 172.28.0.1   TCP 66 42210 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706690473 TSecr=4290840137
   37   0.001511   172.28.0.2 → 172.28.0.1   HTTP 149 GET /10 HTTP/1.1 
   38   0.001510   172.28.0.1 → 172.28.0.2   TCP 74 80 → 42192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290840137 TSecr=706690473 WS=1024
   39   0.001515   172.28.0.1 → 172.28.0.2   TCP 66 80 → 42178 [ACK] Seq=1 Ack=84 Win=65536 Len=0 TSval=4290840137 TSecr=706690473
   40   0.001518   172.28.0.2 → 172.28.0.1   TCP 74 42226 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706690473 TSecr=0 WS=1024
… 1978 more
```

</details>

## Mechanism: Web content discovery with dirb and gobuster (T1595.003)

**Who is who:** the scanner is the lab's `generator` service (dirb or gobuster); the victim is the `victim` service (nginx 1.27 on TCP 80). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant S as Scanner (dirb / gobuster)
  participant V as Web server (nginx)
  loop each word of the list
    S->>V: GET /<word>
    V-->>S: 404 Not Found (most), 200/301/403 (hits)
  end
```

Wordlist scanners request one path per word of a list and report the paths that do not answer 404. On a LAN they send hundreds of requests per second, so one server returns a long burst of 404 answers to one client. gobuster sends the default User-Agent gobuster/<version> (libgobuster DefaultUserAgent); dirb sends a fixed Internet Explorer 6 string, so only the 404 burst identifies it.

### In this trace

```mermaid
sequenceDiagram
  participant S as generator (gobuster, 10 threads)
  participant V as victim (nginx)
  S->>V: 959 GETs, User-Agent gobuster/x
  V-->>S: 404 for almost all
```

### References

- [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster libgobuster/helpers.go DefaultUserAgent](https://github.com/OJ/gobuster/blob/master/libgobuster/helpers.go)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.response.code == 404", "window": 10, "min": 31, "claim": "gobuster wordlist requests answered 404, more than 30 in 10 s"},
  {"filter": "http.user_agent contains \"gobuster/\"", "min": 500, "claim": "default User-Agent gobuster/<version> (libgobuster DefaultUserAgent)"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2018 frames (1..10000)
- PASS 'http.response.code == 404' matches 960 frame(s), at most 960 in any 10 s window, expected 31..∞ in 10 s [claim: gobuster wordlist requests answered 404, more than 30 in 10 s]
- PASS 'http.user_agent contains "gobuster/"' matches 961 frame(s), expected 500..∞ [claim: default User-Agent gobuster/<version> (libgobuster DefaultUserAgent)]
- PASS 'http' matches 1922 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode gobuster"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/gobuster.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/gobuster.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools against a real server (404 rate needs real timing)
- **Server/client:** dirb 2.22 and gobuster (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- **Command:** `cyberlab run <lab> gobuster`
- **Environment:** `MODE=gobuster`, `PCAP=gobuster`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/gobuster.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim gobuster` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-355-web-dirscan-generator:latest` | `sha256:6197d2e0e225` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `66d86c0b2baca6d4…` | same |
| [`gen.sh`](../gen.sh) | `20a897960503b498…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `cecea5282286a6d5…` | same |

Generator output (last 1 lines of [`gobuster.generator.log`](gobuster.generator.log)):

```text
3.5
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-355-web-dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> gobuster` with the copy as `<lab-dir>`. It regenerates `out/gobuster.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
