# benign-hard.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:43:02Z; regenerate with: cyberlab doc <lab> benign-hard.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | http-delivery |
| Standards | [T1189](https://attack.mitre.org/techniques/T1189/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1218.005](https://attack.mitre.org/techniques/T1218/005/) |
| Lab | `snort-g2-http` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:41:56Z |
| Frames | 60 (ether, pcap) |
| Duration | 0.059766 seconds (first packet 2026-12-06 08:41:51.794192 UTC) |
| Size | 8704 bytes |
| SHA-256 | `1c1fb91376c68d8cb24c9b76ac52344cbf3754961fc7be47ad9c42b9a215a023` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.245`** (lab service `generator`, built from `client-image/`) talks to **Server `203.0.113.244`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.245<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>203.0.113.244<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "36 frames" --> n1
  n1 -- "24 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.245` | `1e:ae:34:4f:4f:f5` | `generator` (built from `client-image/`) | 36 | 24 | Docker, while the lab ran |
| Server | `203.0.113.244` | `d2:43:77:66:90:98` | `victim` (built from `victim-image/`) | 24 | 36 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.244` (`victim`), `203.0.113.245` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces, as `mechanism.md` cites them: the brief has no `Standards:` line.

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1189](https://attack.mitre.org/techniques/T1189/) | — |
| ATT&CK technique | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | — |
| ATT&CK technique | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | — |
| ATT&CK technique | [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | — |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

## What it contains


### Exchange

18 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.245
  participant p1 as Server<br/>203.0.113.244
  p0->>p1: [1] 0.000 s TCP 60094 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /index.html?cmd=view#amp;id=3 HTTP/1.1
  p1-->>p0: [6] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.013 s TCP 60098 → 80 [SYN]
  p0->>p1: [14] 0.013 s HTTP GET /index.html?q=quarterly+report#amp;page=2 HTTP/1.1
  p1-->>p0: [16] 0.013 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.025 s TCP 60108 → 80 [SYN]
  p0->>p1: [24] 0.025 s HTTP POST /login/ HTTP/1.1  (application/x-www-form-urle…
  p1-->>p0: [26] 0.026 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.036 s TCP 60118 → 80 [SYN]
  p0->>p1: [34] 0.036 s HTTP GET /files/report.pdf HTTP/1.1
  p1-->>p0: [36] 0.036 s HTTP HTTP/1.1 200 OK  (application/pdf)
  p0->>p1: [41] 0.049 s TCP 60124 → 80 [SYN]
  p0->>p1: [44] 0.049 s HTTP GET /files/archive.zip HTTP/1.1
  p1-->>p0: [46] 0.049 s HTTP HTTP/1.1 200 OK  (application/zip)
  p0->>p1: [51] 0.059 s TCP 60130 → 80 [SYN]
  p0->>p1: [54] 0.059 s HTTP GET /files/notes.txt HTTP/1.1
  p1-->>p0: [56] 0.059 s HTTP HTTP/1.1 200 OK  (text/plain)
  Note over p0,p1: 42 more frame(s) not drawn, 42 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044", "0.046", "0.048", "0.05", "0.052", "0.054", "0.056", "0.058"]
  y-axis "frames"
  bar [10, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0, 8, 2, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 48
  "HTTP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:7720
  ip                                     frames:60 bytes:7720
    tcp                                  frames:60 bytes:7720
      http                               frames:12 bytes:4456
        data-text-lines                  frames:4 bytes:2356
        urlencoded-form                  frames:1 bytes:315
        media                            frames:2 bytes:652
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.245        <-> 203.0.113.244             24 4244 bytes      36 3476 bytes      60 7720 bytes     0.000000000         0.0598
```

Packets (first 40 of 60) (`tshark -n -r benign-hard.pcap`):

```text
    1   0.000000 203.0.113.245 → 203.0.113.244 TCP 74 60094 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1762677369 TSecr=0 WS=1024
    2   0.000028 203.0.113.244 → 203.0.113.245 TCP 74 80 → 60094 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2628212071 TSecr=1762677369 WS=1024
    3   0.000043 203.0.113.245 → 203.0.113.244 TCP 66 60094 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1762677369 TSecr=2628212071
    4   0.000068 203.0.113.245 → 203.0.113.244 HTTP 229 GET /index.html?cmd=view&id=3 HTTP/1.1 
    5   0.000081 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60094 [ACK] Seq=1 Ack=164 Win=65536 Len=0 TSval=2628212071 TSecr=1762677369
    6   0.000690 203.0.113.244 → 203.0.113.245 HTTP 659 HTTP/1.1 200 OK  (text/html)
    7   0.000715 203.0.113.245 → 203.0.113.244 TCP 66 60094 → 80 [ACK] Seq=164 Ack=594 Win=64512 Len=0 TSval=1762677370 TSecr=2628212072
    8   0.000776 203.0.113.245 → 203.0.113.244 TCP 66 60094 → 80 [FIN, ACK] Seq=164 Ack=594 Win=64512 Len=0 TSval=1762677370 TSecr=2628212072
    9   0.000878 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60094 [FIN, ACK] Seq=594 Ack=165 Win=65536 Len=0 TSval=2628212072 TSecr=1762677370
   10   0.000930 203.0.113.245 → 203.0.113.244 TCP 66 60094 → 80 [ACK] Seq=165 Ack=595 Win=64512 Len=0 TSval=1762677370 TSecr=2628212072
   11   0.012653 203.0.113.245 → 203.0.113.244 TCP 74 60098 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1762677382 TSecr=0 WS=1024
   12   0.012703 203.0.113.244 → 203.0.113.245 TCP 74 80 → 60098 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2628212084 TSecr=1762677382 WS=1024
   13   0.012733 203.0.113.245 → 203.0.113.244 TCP 66 60098 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1762677382 TSecr=2628212084
   14   0.012810 203.0.113.245 → 203.0.113.244 HTTP 241 GET /index.html?q=quarterly+report&page=2 HTTP/1.1 
   15   0.012835 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60098 [ACK] Seq=1 Ack=176 Win=65536 Len=0 TSval=2628212084 TSecr=1762677382
   16   0.013379 203.0.113.244 → 203.0.113.245 HTTP 659 HTTP/1.1 200 OK  (text/html)
   17   0.013433 203.0.113.245 → 203.0.113.244 TCP 66 60098 → 80 [ACK] Seq=176 Ack=594 Win=64512 Len=0 TSval=1762677383 TSecr=2628212085
   18   0.013576 203.0.113.245 → 203.0.113.244 TCP 66 60098 → 80 [FIN, ACK] Seq=176 Ack=594 Win=64512 Len=0 TSval=1762677383 TSecr=2628212085
   19   0.013652 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60098 [FIN, ACK] Seq=594 Ack=177 Win=65536 Len=0 TSval=2628212085 TSecr=1762677383
   20   0.013687 203.0.113.245 → 203.0.113.244 TCP 66 60098 → 80 [ACK] Seq=177 Ack=595 Win=64512 Len=0 TSval=1762677383 TSecr=2628212085
   21   0.024833 203.0.113.245 → 203.0.113.244 TCP 74 60108 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1762677394 TSecr=0 WS=1024
   22   0.024900 203.0.113.244 → 203.0.113.245 TCP 74 80 → 60108 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2628212096 TSecr=1762677394 WS=1024
   23   0.024929 203.0.113.245 → 203.0.113.244 TCP 66 60108 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1762677394 TSecr=2628212096
   24   0.024979 203.0.113.245 → 203.0.113.244 HTTP 315 POST /login/ HTTP/1.1  (application/x-www-form-urlencoded)
   25   0.025010 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60108 [ACK] Seq=1 Ack=250 Win=65536 Len=0 TSval=2628212096 TSecr=1762677394
   26   0.025641 203.0.113.244 → 203.0.113.245 HTTP 697 HTTP/1.1 200 OK  (text/html)
   27   0.025690 203.0.113.245 → 203.0.113.244 TCP 66 60108 → 80 [ACK] Seq=250 Ack=632 Win=64512 Len=0 TSval=1762677395 TSecr=2628212097
   28   0.025874 203.0.113.245 → 203.0.113.244 TCP 66 60108 → 80 [FIN, ACK] Seq=250 Ack=632 Win=64512 Len=0 TSval=1762677395 TSecr=2628212097
   29   0.026073 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60108 [FIN, ACK] Seq=632 Ack=251 Win=65536 Len=0 TSval=2628212097 TSecr=1762677395
   30   0.026109 203.0.113.245 → 203.0.113.244 TCP 66 60108 → 80 [ACK] Seq=251 Ack=633 Win=64512 Len=0 TSval=1762677395 TSecr=2628212097
   31   0.035793 203.0.113.245 → 203.0.113.244 TCP 74 60118 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1762677405 TSecr=0 WS=1024
   32   0.035836 203.0.113.244 → 203.0.113.245 TCP 74 80 → 60118 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2628212107 TSecr=1762677405 WS=1024
   33   0.035854 203.0.113.245 → 203.0.113.244 TCP 66 60118 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1762677405 TSecr=2628212107
   34   0.035920 203.0.113.245 → 203.0.113.244 HTTP 221 GET /files/report.pdf HTTP/1.1 
   35   0.035934 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60118 [ACK] Seq=1 Ack=156 Win=65536 Len=0 TSval=2628212107 TSecr=1762677405
   36   0.036299 203.0.113.244 → 203.0.113.245 HTTP 331 HTTP/1.1 200 OK  (application/pdf)
   37   0.036326 203.0.113.245 → 203.0.113.244 TCP 66 60118 → 80 [ACK] Seq=156 Ack=266 Win=64512 Len=0 TSval=1762677405 TSecr=2628212107
   38   0.036439 203.0.113.245 → 203.0.113.244 TCP 66 60118 → 80 [FIN, ACK] Seq=156 Ack=266 Win=64512 Len=0 TSval=1762677406 TSecr=2628212107
   39   0.036468 203.0.113.244 → 203.0.113.245 TCP 66 80 → 60118 [FIN, ACK] Seq=266 Ack=157 Win=65536 Len=0 TSval=2628212108 TSecr=1762677406
   40   0.036489 203.0.113.245 → 203.0.113.244 TCP 66 60118 → 80 [ACK] Seq=157 Ack=267 Win=64512 Len=0 TSval=1762677406 TSecr=2628212108
… 20 more
```

</details>

## Mechanism: http-delivery

### In this trace

_`mechanism.md` has no `## benign-hard.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- T1189 Drive-by Compromise — https://attack.mitre.org/techniques/T1189/
- T1505.003 Web Shell — https://attack.mitre.org/techniques/T1505/003/
- T1566.002 Spearphishing Link — https://attack.mitre.org/techniques/T1566/002/
- HTA (HTML Application), MSHTA — https://attack.mitre.org/techniques/T1218/005/

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\"", "min": 1, "claim": "ordinary form post"},
  {"filter": "http.request.uri contains \"report.pdf\"", "min": 1, "claim": "document download"},
  {"filter": "http.request.uri contains \".exe\"", "max": 0, "claim": "no executable"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..10000)
- PASS 'http.request.method == "POST"' matches 1 frame(s), expected 1..∞ [claim: ordinary form post]
- PASS 'http.request.uri contains "report.pdf"' matches 1 frame(s), expected 1..∞ [claim: document download]
- PASS 'http.request.uri contains ".exe"' matches 0 frame(s), expected 0..0 [claim: no executable]
- PASS 'http' matches 12 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-hard"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-hard.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign-hard.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> benign-hard`
- **Environment:** `MODE=benign-hard`, `PCAP=benign-hard`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-hard.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim benign-hard` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-snort-g2-http-generator:latest` | `sha256:a12d8f308a4a` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-snort-g2-http-victim:latest` | `sha256:fea131be684a` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `299e37ed068172dd…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `8f99a49bf8023ab0…` | same |
| [`client-image/run.sh`](../client-image/run.sh) | `7ab46bdc73418874…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `b21613bd9502a300…` | same |
| [`victim-image/apache-lab.conf`](../victim-image/apache-lab.conf) | `7406dd13ca80dbba…` | same |
| [`victim-image/cgi/shell.cgi`](../victim-image/cgi/shell.cgi) | `e473d47560d3312d…` | same |
| [`victim-image/site/download.html`](../victim-image/site/download.html) | `193c6aad175a5d48…` | same |
| [`victim-image/site/index.html`](../victim-image/site/index.html) | `42e95ca1f934837b…` | same |
| [`victim-image/site/style.css`](../victim-image/site/style.css) | `1bf2883c671aeeb9…` | same |
| [`victim-image/site/update.hta`](../victim-image/site/update.hta) | `d2bd8bec364d2de4…` | same |
| [`victim-image/site/login/index.html`](../victim-image/site/login/index.html) | `210cb1f6fc8f18a3…` | same |

Generator output (last 1 lines of [`benign-hard.generator.log`](benign-hard.generator.log)):

```text
mode benign-hard done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`snort-g2-http`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-hard` with the copy as `<lab-dir>`. It regenerates `out/benign-hard.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
