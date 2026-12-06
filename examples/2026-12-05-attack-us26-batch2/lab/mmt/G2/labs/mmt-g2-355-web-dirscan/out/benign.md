# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:33Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Browsing: 17 requests, 6 404 answers; rules 355 and 356 stay silent.

| | |
|---|---|
| Mission | web content discovery (wordlist scanning) with dirb and gobuster against a web server, plus browsing as benign |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `mmt-g2-355-web-dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:32Z |
| Frames | 192 (ether, pcap) |
| Duration | 5.100018 seconds (first packet 2026-12-05 20:45:23.700670 UTC) |
| Size | 32578 bytes |
| SHA-256 | `a437eff87383aab8347dc5c2f94445a7b9e87ed60731dc1d36d41337a577d87a` |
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
  n0 -- "113 frames" --> n1
  n1 -- "79 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `ee:c8:6c:70:46:91` | `generator` (built from `generator-image/`) | 113 | 79 | Docker, while the lab ran |
| Server | `172.28.0.1` | `ca:02:36:da:8b:68` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 79 | 113 | Docker, while the lab ran |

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

30 of 192 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 51624 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.007 s TCP 51628 → 80 [SYN]
  p0->>p1: [16] 0.007 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [18] 0.007 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.008 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 0.014 s TCP 51632 → 80 [SYN]
  p0->>p1: [28] 0.014 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [30] 0.014 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [35] 1.022 s TCP 51644 → 80 [SYN]
  p0->>p1: [38] 1.022 s HTTP GET / HTTP/1.1
  p1-->>p0: [40] 1.022 s TCP HTTP/1.1 200 OK
  p1-->>p0: [42] 1.022 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [47] 1.028 s TCP 51652 → 80 [SYN]
  p0->>p1: [50] 1.028 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [52] 1.029 s TCP HTTP/1.1 200 OK
  p1-->>p0: [54] 1.029 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [59] 1.034 s TCP 51656 → 80 [SYN]
  p0->>p1: [62] 1.034 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [64] 1.035 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [69] 2.040 s TCP 51668 → 80 [SYN]
  p0->>p1: [72] 2.040 s HTTP GET / HTTP/1.1
  p1-->>p0: [74] 2.040 s TCP HTTP/1.1 200 OK
  p1-->>p0: [76] 2.040 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [81] 2.047 s TCP 51670 → 80 [SYN]
  p0->>p1: [84] 2.047 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [86] 2.047 s TCP HTTP/1.1 200 OK
  p1-->>p0: [88] 2.047 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 162 more frame(s) not drawn, 130 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [34, 0, 0, 0, 0, 34, 0, 0, 0, 0, 34, 0, 0, 0, 0, 34, 0, 0, 0, 0, 34, 0, 0, 0, 0, 22]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 158
  "HTTP" : 34
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:192 bytes:29482
  ip                                     frames:192 bytes:29482
    tcp                                  frames:192 bytes:29482
      http                               frames:34 bytes:16164
        data-text-lines                  frames:17 bytes:12029
          tcp.segments                   frames:11 bytes:7373
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                79 18 kB         113 10 kB         192 29 kB         0.000000000         5.1000
```

Packets (first 40 of 192) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 51624 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706701184 TSecr=0 WS=1024
    2   0.000028   172.28.0.1 → 172.28.0.2   TCP 74 80 → 51624 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290850848 TSecr=706701184 WS=1024
    3   0.000048   172.28.0.2 → 172.28.0.1   TCP 66 51624 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706701184 TSecr=4290850848
    4   0.000102   172.28.0.2 → 172.28.0.1   HTTP 236 GET / HTTP/1.1 
    5   0.000111   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51624 [ACK] Seq=1 Ack=171 Win=65536 Len=0 TSval=4290850848 TSecr=706701184
    6   0.000211   172.28.0.1 → 172.28.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000227   172.28.0.2 → 172.28.0.1   TCP 66 51624 → 80 [ACK] Seq=171 Ack=239 Win=64512 Len=0 TSval=706701184 TSecr=4290850848
    8   0.000249   172.28.0.1 → 172.28.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000253   172.28.0.2 → 172.28.0.1   TCP 66 51624 → 80 [ACK] Seq=171 Ack=854 Win=64512 Len=0 TSval=706701184 TSecr=4290850848
   10   0.000349   172.28.0.2 → 172.28.0.1   TCP 66 51624 → 80 [FIN, ACK] Seq=171 Ack=854 Win=64512 Len=0 TSval=706701184 TSecr=4290850848
   11   0.000367   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51624 [FIN, ACK] Seq=854 Ack=172 Win=65536 Len=0 TSval=4290850848 TSecr=706701184
   12   0.000375   172.28.0.2 → 172.28.0.1   TCP 66 51624 → 80 [ACK] Seq=172 Ack=855 Win=64512 Len=0 TSval=706701184 TSecr=4290850848
   13   0.007239   172.28.0.2 → 172.28.0.1   TCP 74 51628 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706701191 TSecr=0 WS=1024
   14   0.007270   172.28.0.1 → 172.28.0.2   TCP 74 80 → 51628 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290850855 TSecr=706701191 WS=1024
   15   0.007287   172.28.0.2 → 172.28.0.1   TCP 66 51628 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706701191 TSecr=4290850855
   16   0.007340   172.28.0.2 → 172.28.0.1   HTTP 246 GET /index.html HTTP/1.1 
   17   0.007347   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51628 [ACK] Seq=1 Ack=181 Win=65536 Len=0 TSval=4290850855 TSecr=706701191
   18   0.007480   172.28.0.1 → 172.28.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.007516   172.28.0.2 → 172.28.0.1   TCP 66 51628 → 80 [ACK] Seq=181 Ack=239 Win=64512 Len=0 TSval=706701191 TSecr=4290850855
   20   0.007544   172.28.0.1 → 172.28.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   0.007556   172.28.0.2 → 172.28.0.1   TCP 66 51628 → 80 [ACK] Seq=181 Ack=854 Win=64512 Len=0 TSval=706701191 TSecr=4290850855
   22   0.007656   172.28.0.2 → 172.28.0.1   TCP 66 51628 → 80 [FIN, ACK] Seq=181 Ack=854 Win=64512 Len=0 TSval=706701191 TSecr=4290850855
   23   0.007708   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51628 [FIN, ACK] Seq=854 Ack=182 Win=65536 Len=0 TSval=4290850855 TSecr=706701191
   24   0.007746   172.28.0.2 → 172.28.0.1   TCP 66 51628 → 80 [ACK] Seq=182 Ack=855 Win=64512 Len=0 TSval=706701191 TSecr=4290850855
   25   0.014182   172.28.0.2 → 172.28.0.1   TCP 74 51632 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706701198 TSecr=0 WS=1024
   26   0.014211   172.28.0.1 → 172.28.0.2   TCP 74 80 → 51632 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290850862 TSecr=706701198 WS=1024
   27   0.014229   172.28.0.2 → 172.28.0.1   TCP 66 51632 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706701198 TSecr=4290850862
   28   0.014284   172.28.0.2 → 172.28.0.1   HTTP 247 GET /favicon.ico HTTP/1.1 
   29   0.014291   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51632 [ACK] Seq=1 Ack=182 Win=65536 Len=0 TSval=4290850862 TSecr=706701198
   30   0.014422   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   31   0.014449   172.28.0.2 → 172.28.0.1   TCP 66 51632 → 80 [ACK] Seq=182 Ack=711 Win=64512 Len=0 TSval=706701198 TSecr=4290850862
   32   0.014533   172.28.0.2 → 172.28.0.1   TCP 66 51632 → 80 [FIN, ACK] Seq=182 Ack=711 Win=64512 Len=0 TSval=706701198 TSecr=4290850862
   33   0.014566   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51632 [FIN, ACK] Seq=711 Ack=183 Win=65536 Len=0 TSval=4290850862 TSecr=706701198
   34   0.014588   172.28.0.2 → 172.28.0.1   TCP 66 51632 → 80 [ACK] Seq=183 Ack=712 Win=64512 Len=0 TSval=706701198 TSecr=4290850862
   35   1.022086   172.28.0.2 → 172.28.0.1   TCP 74 51644 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706702206 TSecr=0 WS=1024
   36   1.022118   172.28.0.1 → 172.28.0.2   TCP 74 80 → 51644 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290851870 TSecr=706702206 WS=1024
   37   1.022138   172.28.0.2 → 172.28.0.1   TCP 66 51644 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706702206 TSecr=4290851870
   38   1.022191   172.28.0.2 → 172.28.0.1   HTTP 236 GET / HTTP/1.1 
   39   1.022202   172.28.0.1 → 172.28.0.2   TCP 66 80 → 51644 [ACK] Seq=1 Ack=171 Win=65536 Len=0 TSval=4290851870 TSecr=706702206
   40   1.022288   172.28.0.1 → 172.28.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
… 152 more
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
  participant C as generator (curl, Chrome UA)
  participant V as victim (nginx)
  C->>V: 17 GETs over 5 s (6 answered 404)
```

### References

- [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster libgobuster/helpers.go DefaultUserAgent](https://github.com/OJ/gobuster/blob/master/libgobuster/helpers.go)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.response.code == 404", "window": 10, "max": 30, "claim": "rule 355 threshold not reached"},
  {"filter": "http.user_agent contains \"gobuster\"", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 192 frames (1..10000)
- PASS 'http.request' matches 17 frame(s), expected 15..∞
- PASS 'http' matches 34 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.response.code == 404' matches 6 frame(s), at most 6 in any 10 s window, expected 0..30 in 10 s [claim: rule 355 threshold not reached]
- PASS 'http.user_agent contains "gobuster"' matches 0 frame(s), expected 0..0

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

- **Generator:** lab — real tools against a real server (404 rate needs real timing)
- **Server/client:** dirb 2.22 and gobuster (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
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

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-355-web-dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
