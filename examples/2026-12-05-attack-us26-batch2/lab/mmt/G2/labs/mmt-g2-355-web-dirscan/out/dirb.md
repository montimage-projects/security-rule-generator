# dirb.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:07Z; regenerate with: cyberlab doc <lab> dirb.pcap -->

Dirb default: 959 GETs, almost all 404; rule 355: more than 30 404 in 10 s; fires.

| | |
|---|---|
| Mission | web content discovery (wordlist scanning) with dirb and gobuster against a web server, plus browsing as benign |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `mmt-g2-355-web-dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:06Z |
| Frames | 1930 (ether, pcap) |
| Duration | 0.067558 seconds (first packet 2026-12-05 20:45:02.073658 UTC) |
| Size | 950978 bytes |
| SHA-256 | `ff459b483b0409612dc7293bd6a026423298302b153ac22d3229ccb4eb6f9d41` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.28.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "966 frames" --> n1
  n1 -- "964 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `0e:78:23:d6:39:7a` | `generator` (built from `generator-image/`) | 966 | 964 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `f2:68:c8:fa:87:38` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 964 | 966 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 1930 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 44512 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /randomfile1 HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [8] 0.000 s HTTP GET /frand2 HTTP/1.1
  p1-->>p0: [9] 0.000 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [10] 0.003 s HTTP GET /0 HTTP/1.1
  p1-->>p0: [11] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [12] 0.003 s HTTP GET /00 HTTP/1.1
  p1-->>p0: [13] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [14] 0.003 s HTTP GET /01 HTTP/1.1
  p1-->>p0: [15] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [16] 0.003 s HTTP GET /02 HTTP/1.1
  p1-->>p0: [17] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [18] 0.003 s HTTP GET /03 HTTP/1.1
  p1-->>p0: [19] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [20] 0.003 s HTTP GET /1 HTTP/1.1
  p1-->>p0: [21] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [22] 0.003 s HTTP GET /10 HTTP/1.1
  p1-->>p0: [23] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [24] 0.003 s HTTP GET /100 HTTP/1.1
  p1-->>p0: [25] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [26] 0.003 s HTTP GET /1000 HTTP/1.1
  p1-->>p0: [27] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [28] 0.004 s HTTP GET /123 HTTP/1.1
  p1-->>p0: [29] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [30] 0.004 s HTTP GET /2 HTTP/1.1
  p1-->>p0: [31] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [32] 0.004 s HTTP GET /20 HTTP/1.1
  p1-->>p0: [33] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [34] 0.004 s HTTP GET /200 HTTP/1.1
  Note over p0,p1: 1900 more frame(s) not drawn, 7 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065"]
  y-axis "frames"
  bar [60, 175, 143, 87, 152, 178, 168, 111, 119, 158, 176, 177, 178, 48]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 1922
  "TCP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1930 bytes:920074
  ip                                     frames:1930 bytes:920074
    tcp                                  frames:1930 bytes:920074
      http                               frames:1922 bytes:919530
        data-text-lines                  frames:961 bytes:745736
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1               964 745 kB        966 174 kB       1930 920 kB        0.000000000         0.0676
```

Packets (first 40 of 1930) (`tshark -n -r dirb.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 44512 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706679557 TSecr=0 WS=1024
    2   0.000015   172.28.0.1 → 172.28.0.2   TCP 74 80 → 44512 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290829221 TSecr=706679557 WS=1024
    3   0.000023   172.28.0.2 → 172.28.0.1   TCP 66 44512 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706679557 TSecr=4290829221
    4   0.000053   172.28.0.2 → 172.28.0.1   HTTP 186 GET /randomfile1 HTTP/1.1 
    5   0.000056   172.28.0.1 → 172.28.0.2   TCP 66 80 → 44512 [ACK] Seq=1 Ack=121 Win=65536 Len=0 TSval=4290829221 TSecr=706679557
    6   0.000183   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
    7   0.000197   172.28.0.2 → 172.28.0.1   TCP 66 44512 → 80 [ACK] Seq=121 Ack=711 Win=64512 Len=0 TSval=706679557 TSecr=4290829221
    8   0.000230   172.28.0.2 → 172.28.0.1   HTTP 181 GET /frand2 HTTP/1.1 
    9   0.000360   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   10   0.002915   172.28.0.2 → 172.28.0.1   HTTP 176 GET /0 HTTP/1.1 
   11   0.003028   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   12   0.003083   172.28.0.2 → 172.28.0.1   HTTP 177 GET /00 HTTP/1.1 
   13   0.003138   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   14   0.003169   172.28.0.2 → 172.28.0.1   HTTP 177 GET /01 HTTP/1.1 
   15   0.003202   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   16   0.003226   172.28.0.2 → 172.28.0.1   HTTP 177 GET /02 HTTP/1.1 
   17   0.003261   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   18   0.003283   172.28.0.2 → 172.28.0.1   HTTP 177 GET /03 HTTP/1.1 
   19   0.003313   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   20   0.003335   172.28.0.2 → 172.28.0.1   HTTP 176 GET /1 HTTP/1.1 
   21   0.003361   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   22   0.003382   172.28.0.2 → 172.28.0.1   HTTP 177 GET /10 HTTP/1.1 
   23   0.003405   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   24   0.003425   172.28.0.2 → 172.28.0.1   HTTP 178 GET /100 HTTP/1.1 
   25   0.003454   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   26   0.003476   172.28.0.2 → 172.28.0.1   HTTP 179 GET /1000 HTTP/1.1 
   27   0.003503   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   28   0.003594   172.28.0.2 → 172.28.0.1   HTTP 178 GET /123 HTTP/1.1 
   29   0.003662   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   30   0.003751   172.28.0.2 → 172.28.0.1   HTTP 176 GET /2 HTTP/1.1 
   31   0.003806   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   32   0.003881   172.28.0.2 → 172.28.0.1   HTTP 177 GET /20 HTTP/1.1 
   33   0.003932   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   34   0.003998   172.28.0.2 → 172.28.0.1   HTTP 178 GET /200 HTTP/1.1 
   35   0.004045   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   36   0.004105   172.28.0.2 → 172.28.0.1   HTTP 179 GET /2000 HTTP/1.1 
   37   0.004147   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   38   0.004203   172.28.0.2 → 172.28.0.1   HTTP 179 GET /2001 HTTP/1.1 
   39   0.004243   172.28.0.1 → 172.28.0.2   HTTP 776 HTTP/1.1 404 Not Found  (text/html)
   40   0.004297   172.28.0.2 → 172.28.0.1   HTTP 179 GET /2002 HTTP/1.1
… 1890 more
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
  participant S as generator (dirb)
  participant V as victim (nginx)
  S->>V: 959 GETs (small.txt)
  V-->>S: 404 for almost all
```

### References

- [T1595.003 Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster libgobuster/helpers.go DefaultUserAgent](https://github.com/OJ/gobuster/blob/master/libgobuster/helpers.go)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.response.code == 404", "window": 10, "min": 31, "claim": "dirb wordlist requests answered 404, more than 30 in 10 s"},
  {"filter": "http.request", "min": 500, "claim": "small.txt has 959 words"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1930 frames (1..10000)
- PASS 'http.response.code == 404' matches 961 frame(s), at most 961 in any 10 s window, expected 31..∞ in 10 s [claim: dirb wordlist requests answered 404, more than 30 in 10 s]
- PASS 'http.request' matches 961 frame(s), expected 500..∞ [claim: small.txt has 959 words]
- PASS 'http' matches 1922 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dirb"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dirb.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/dirb.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real tools against a real server (404 rate needs real timing)
- **Server/client:** dirb 2.22 and gobuster (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- **Command:** `cyberlab run <lab> dirb`
- **Environment:** `MODE=dirb`, `PCAP=dirb`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dirb.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim dirb` |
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

Generator output (last 15 lines of [`dirb.generator.log`](dirb.generator.log)):

```text
START_TIME: Sat Dec  5 20:45:02 2026
URL_BASE: http://victim/
WORDLIST_FILES: /usr/share/dirb/wordlists/small.txt
OPTION: Not Recursive
OPTION: Silent Mode

-----------------

GENERATED WORDS: 959

---- Scanning URL: http://victim/ ----

-----------------
END_TIME: Sat Dec  5 20:45:02 2026
DOWNLOADED: 959 - FOUND: 0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-355-web-dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dirb` with the copy as `<lab-dir>`. It regenerates `out/dirb.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
