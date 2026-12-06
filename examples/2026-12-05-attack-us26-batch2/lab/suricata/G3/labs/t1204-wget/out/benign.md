# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:02Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Wget fetches text, HTML and PDF; the same .exe fetched with a Chrome User-Agent; rule 1092320 stays silent.

| | |
|---|---|
| Mission | a user follows a malicious link with GNU Wget and downloads an executable (inert PE and ELF stand-ins), and normal Wget and browser downloads |
| Standards | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) |
| Lab | `t1204-wget` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:07Z |
| Frames | 48 (ether, pcap) |
| Duration | 0.011893 seconds (first packet 2026-12-05 20:55:03.296777 UTC) |
| Size | 6284 bytes |
| SHA-256 | `b47b78d65afb00ec1da8648df410d62ffc8eebc2d8a6c0cb31cc7da071ff6b19` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "28 frames" --> n1
  n1 -- "20 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `1e:24:4f:fa:76:5f` | `generator` (built from `generator-image/`) | 28 | 20 | Docker, while the lab ran |
| Server | `172.28.0.1` | `0e:ce:15:2a:c1:27` | `victim` (`nginx:1.27-alpine`) | 20 | 28 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | User Execution: Malicious Link (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1204.001 (a user clicks or runs a link that downloads a payload) with the dataset's named tool, GNU Wget → real wget fetches inert executables from a real nginx

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80 and TCP 8080 (the dataset names TCP: a non-standard port is traced)
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh for rule 1092320 (helper 1092321)
- **Mission scope:** HTTP downloads by GNU Wget of Windows/Linux executables from a link, for Suricata rule 1092320
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

16 of 48 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 52884 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /readme.txt HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/plain)
  p0->>p1: [13] 0.005 s TCP 52888 → 80 [SYN]
  p0->>p1: [16] 0.005 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [18] 0.005 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.006 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 0.008 s TCP 50716 → 8080 [SYN]
  p0->>p1: [28] 0.008 s HTTP GET /report.pdf HTTP/1.1
  p1-->>p0: [30] 0.009 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 0.009 s HTTP HTTP/1.1 200 OK  (application/pdf)
  p0->>p1: [37] 0.011 s TCP 52890 → 80 [SYN]
  p0->>p1: [40] 0.011 s HTTP GET /invoice-2026-12.exe HTTP/1.1
  p1-->>p0: [42] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 0.012 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 32 more frame(s) not drawn, 32 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011"]
  y-axis "frames"
  bar [9, 0, 0, 3, 0, 12, 0, 0, 9, 3, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 40
  "HTTP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:48 bytes:5492
  ip                                     frames:48 bytes:5492
    tcp                                  frames:48 bytes:5492
      http                               frames:8 bytes:1820
        data-text-lines                  frames:2 bytes:242
          tcp.segments                   frames:2 bytes:242
        media                            frames:1 bytes:98
          tcp.segments                   frames:1 bytes:98
        data                             frames:1 bytes:578
          tcp.segments                   frames:1 bytes:578
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                20 2974 bytes      28 2518 bytes      48 5492 bytes     0.000000000         0.0119
```

Packets (first 40 of 48) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 52884 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707280780 TSecr=0 WS=1024
    2   0.000012   172.28.0.1 → 172.28.0.2   TCP 74 80 → 52884 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291430444 TSecr=707280780 WS=1024
    3   0.000021   172.28.0.2 → 172.28.0.1   TCP 66 52884 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707280780 TSecr=4291430444
    4   0.000039   172.28.0.2 → 172.28.0.1   HTTP 197 GET /readme.txt HTTP/1.1 
    5   0.000040   172.28.0.1 → 172.28.0.2   TCP 66 80 → 52884 [ACK] Seq=1 Ack=132 Win=65536 Len=0 TSval=4291430444 TSecr=707280780
    6   0.000221   172.28.0.1 → 172.28.0.2   TCP 303 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000264   172.28.0.2 → 172.28.0.1   TCP 66 52884 → 80 [ACK] Seq=132 Ack=238 Win=64512 Len=0 TSval=707280780 TSecr=4291430444
    8   0.000291   172.28.0.1 → 172.28.0.2   HTTP 99 HTTP/1.1 200 OK  (text/plain)
    9   0.000300   172.28.0.2 → 172.28.0.1   TCP 66 52884 → 80 [ACK] Seq=132 Ack=271 Win=64512 Len=0 TSval=707280780 TSecr=4291430444
   10   0.003702   172.28.0.2 → 172.28.0.1   TCP 66 52884 → 80 [FIN, ACK] Seq=132 Ack=271 Win=64512 Len=0 TSval=707280783 TSecr=4291430444
   11   0.003736   172.28.0.1 → 172.28.0.2   TCP 66 80 → 52884 [FIN, ACK] Seq=271 Ack=133 Win=65536 Len=0 TSval=4291430447 TSecr=707280783
   12   0.003759   172.28.0.2 → 172.28.0.1   TCP 66 52884 → 80 [ACK] Seq=133 Ack=272 Win=64512 Len=0 TSval=707280783 TSecr=4291430447
   13   0.005341   172.28.0.2 → 172.28.0.1   TCP 74 52888 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707280785 TSecr=0 WS=1024
   14   0.005352   172.28.0.1 → 172.28.0.2   TCP 74 80 → 52888 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291430449 TSecr=707280785 WS=1024
   15   0.005360   172.28.0.2 → 172.28.0.1   TCP 66 52888 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707280785 TSecr=4291430449
   16   0.005374   172.28.0.2 → 172.28.0.1   HTTP 197 GET /index.html HTTP/1.1 
   17   0.005376   172.28.0.1 → 172.28.0.2   TCP 66 80 → 52888 [ACK] Seq=1 Ack=132 Win=65536 Len=0 TSval=4291430449 TSecr=707280785
   18   0.005492   172.28.0.1 → 172.28.0.2   TCP 302 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.005512   172.28.0.2 → 172.28.0.1   TCP 66 52888 → 80 [ACK] Seq=132 Ack=237 Win=64512 Len=0 TSval=707280785 TSecr=4291430449
   20   0.005527   172.28.0.1 → 172.28.0.2   HTTP 143 HTTP/1.1 200 OK  (text/html)
   21   0.005531   172.28.0.2 → 172.28.0.1   TCP 66 52888 → 80 [ACK] Seq=132 Ack=314 Win=64512 Len=0 TSval=707280785 TSecr=4291430449
   22   0.005792   172.28.0.2 → 172.28.0.1   TCP 66 52888 → 80 [FIN, ACK] Seq=132 Ack=314 Win=64512 Len=0 TSval=707280786 TSecr=4291430449
   23   0.005803   172.28.0.1 → 172.28.0.2   TCP 66 80 → 52888 [FIN, ACK] Seq=314 Ack=133 Win=65536 Len=0 TSval=4291430450 TSecr=707280786
   24   0.005811   172.28.0.2 → 172.28.0.1   TCP 66 52888 → 80 [ACK] Seq=133 Ack=315 Win=64512 Len=0 TSval=707280786 TSecr=4291430450
   25   0.008417   172.28.0.2 → 172.28.0.1   TCP 74 50716 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707280788 TSecr=0 WS=1024
   26   0.008436   172.28.0.1 → 172.28.0.2   TCP 74 8080 → 50716 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291430452 TSecr=707280788 WS=1024
   27   0.008452   172.28.0.2 → 172.28.0.1   TCP 66 50716 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707280788 TSecr=4291430452
   28   0.008484   172.28.0.2 → 172.28.0.1   HTTP 202 GET /report.pdf HTTP/1.1 
   29   0.008493   172.28.0.1 → 172.28.0.2   TCP 66 8080 → 50716 [ACK] Seq=1 Ack=137 Win=65536 Len=0 TSval=4291430452 TSecr=707280788
   30   0.008520   172.28.0.1 → 172.28.0.2   TCP 308 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   0.008531   172.28.0.2 → 172.28.0.1   TCP 66 50716 → 8080 [ACK] Seq=137 Ack=243 Win=64512 Len=0 TSval=707280788 TSecr=4291430452
   32   0.008536   172.28.0.1 → 172.28.0.2   HTTP 98 HTTP/1.1 200 OK  (application/pdf)
   33   0.008541   172.28.0.2 → 172.28.0.1   TCP 66 50716 → 8080 [ACK] Seq=137 Ack=275 Win=64512 Len=0 TSval=707280788 TSecr=4291430452
   34   0.009073   172.28.0.2 → 172.28.0.1   TCP 66 50716 → 8080 [FIN, ACK] Seq=137 Ack=275 Win=64512 Len=0 TSval=707280789 TSecr=4291430452
   35   0.009108   172.28.0.1 → 172.28.0.2   TCP 66 8080 → 50716 [FIN, ACK] Seq=275 Ack=138 Win=65536 Len=0 TSval=4291430453 TSecr=707280789
   36   0.009128   172.28.0.2 → 172.28.0.1   TCP 66 50716 → 8080 [ACK] Seq=138 Ack=276 Win=64512 Len=0 TSval=707280789 TSecr=4291430453
   37   0.011417   172.28.0.2 → 172.28.0.1   TCP 74 52890 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707280791 TSecr=0 WS=1024
   38   0.011427   172.28.0.1 → 172.28.0.2   TCP 74 80 → 52890 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291430455 TSecr=707280791 WS=1024
   39   0.011436   172.28.0.2 → 172.28.0.1   TCP 66 52890 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707280791 TSecr=4291430455
   40   0.011451   172.28.0.2 → 172.28.0.1   HTTP 306 GET /invoice-2026-12.exe HTTP/1.1
… 8 more
```

</details>

## Mechanism: malicious link fetched with Wget

**Who is who:** the victim user is the lab's `generator` service running GNU Wget; the attacker's download server is the `victim` service, nginx serving the files in www/. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant U as generator (user running wget)
  participant S as victim (download server)
  U->>S: GET /invoice-2026-12.exe (User-Agent Wget/1.21.3)
  S-->>U: 200 application/octet-stream, body starts "MZ"
  U->>S: GET :8080/dl/update (User-Agent Wget/1.21.3)
  S-->>U: 200, body starts 0x7f "ELF"
```

The user is lured into running a link with a command-line downloader. A detector keys on the pair: the request comes from Wget (User-Agent Wget/<version>) and the response body starts with an executable magic (MZ for PE, 0x7f ELF), on any port. Wget fetching documents, or a browser fetching an executable, is normal. The files here are inert stand-ins (magic bytes and zeros).

### In this trace

```mermaid
sequenceDiagram
  participant U as generator
  participant S as victim
  U->>S: wget readme.txt, index.html, :8080/report.pdf, browser-UA download of the .exe
```

Rule 1092320 stays silent. Lab capture.

### References

- [GNU Wget manual](https://www.gnu.org/software/wget/manual/wget.html) — Wget identifies as "Wget/version"
- [T1204.001](https://attack.mitre.org/techniques/T1204/001/) — Malicious Link

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Wget/\"", "min": 3, "claim": "Wget fetches text, HTML and PDF"},
  {"filter": "http.user_agent contains \"Wget/\" && (http.request.uri contains \".exe\" || http.request.uri contains \"/dl/update\")", "max": 0, "claim": "Wget never fetches an executable"},
  {"filter": "http.request.uri contains \"invoice-2026-12.exe\" && http.user_agent contains \"Chrome/\"", "min": 1, "claim": "look-alike: the same .exe fetched with a browser User-Agent"},
  {"filter": "http.response.code == 200", "min": 4},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 48 frames (1..10000)
- PASS 'http.user_agent contains "Wget/"' matches 3 frame(s), expected 3..∞ [claim: Wget fetches text, HTML and PDF]
- PASS 'http.user_agent contains "Wget/" && (http.request.uri contains ".exe" || http.request.uri contains "/dl/update")' matches 0 frame(s), expected 0..0 [claim: Wget never fetches an executable]
- PASS 'http.request.uri contains "invoice-2026-12.exe" && http.user_agent contains "Chrome/"' matches 1 frame(s), expected 1..∞ [claim: look-alike: the same .exe fetched with a browser User-Agent]
- PASS 'http.response.code == 200' matches 4 frame(s), expected 4..∞
- PASS 'http' matches 8 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — real wget, real server
- **Server/client:** nginx:1.27-alpine serving www/; GNU Wget from debian:12-slim (generator-image)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80 or tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/wget.sh victim benign` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-t1204-wget-generator:latest` | `sha256:670b645d305e` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`client.py`](../client.py) | `01c108a66aea7645…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `40642c5aad3b9846…` | same |
| [`mkfiles.py`](../mkfiles.py) | `6c988941d70a11d1…` | same |
| [`nginx.conf`](../nginx.conf) | `0419fd58123a7351…` | same |
| [`wget.sh`](../wget.sh) | `63dff70c5dbb38f9…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `0bd2120c2816875d…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `05cd397a16276452…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `669bc36e489bfd30…` | same |
| [`www/index.html`](../www/index.html) | `d08bebf32f27756f…` | same |
| [`www/invoice-2026-12.exe`](../www/invoice-2026-12.exe) | `ce01caff7ad89932…` | same |
| [`www/readme.txt`](../www/readme.txt) | `83e15feba56e3a3a…` | same |
| [`www/report.pdf`](../www/report.pdf) | `35be8e3cb15102c7…` | same |
| [`www/dl/update`](../www/dl/update) | `b91adcfcdcf30985…` | same |

Generator output (last 5 lines of [`benign.generator.log`](benign.generator.log)):

```text
GNU Wget 1.21.3 built on linux-gnu.
2026-12-05 20:55:03 URL:http://victim/readme.txt [33/33] -> "readme.txt" [1]
2026-12-05 20:55:03 URL:http://victim/index.html [77/77] -> "index.html" [1]
2026-12-05 20:55:03 URL:http://victim:8080/report.pdf [32/32] -> "report.pdf" [1]
2026-12-05 20:55:03 URL:http://victim/invoice-2026-12.exe [512/512] -> "browser-dl.exe" [1]
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1204-wget`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
