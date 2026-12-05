# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:02Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Wget default: a PE stand-in on 80 and an ELF stand-in on 8080; rule 1092320 fires.

| | |
|---|---|
| Mission | a user follows a malicious link with GNU Wget and downloads an executable (inert PE and ELF stand-ins), and normal Wget and browser downloads |
| Standards | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) |
| Lab | `t1204-wget` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:55Z |
| Frames | 24 (ether, pcap) |
| Duration | 0.009828 seconds (first packet 2026-12-05 20:54:51.716898 UTC) |
| Size | 3573 bytes |
| SHA-256 | `0ec782f93b8699d583eec193948fa9f1585765fd858264117fa747816b7b3941` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.28.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "14 frames" --> n1
  n1 -- "10 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `c2:d4:b7:00:fe:39` | `generator` (built from `generator-image/`) | 14 | 10 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `ca:7b:c0:d8:14:7d` | `victim` (`nginx:1.27-alpine`) | 10 | 14 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

8 of 24 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 47648 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /invoice-2026-12.exe HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.009 s TCP 48368 → 8080 [SYN]
  p0->>p1: [16] 0.009 s HTTP GET /dl/update HTTP/1.1
  p1-->>p0: [18] 0.009 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.009 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 16 more frame(s) not drawn, 16 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009"]
  y-axis "frames"
  bar [9, 0, 0, 0, 0, 0, 3, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 20
  "HTTP" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:24 bytes:3165
  ip                                     frames:24 bytes:3165
    tcp                                  frames:24 bytes:3165
      http                               frames:4 bytes:1307
        data                             frames:2 bytes:900
          tcp.segments                   frames:2 bytes:900
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                10 1950 bytes      14 1215 bytes      24 3165 bytes     0.000000000         0.0098
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 47648 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707269200 TSecr=0 WS=1024
    2   0.000019   172.28.0.1 → 172.28.0.2   TCP 74 80 → 47648 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291418864 TSecr=707269200 WS=1024
    3   0.000030   172.28.0.2 → 172.28.0.1   TCP 66 47648 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707269200 TSecr=4291418864
    4   0.000054   172.28.0.2 → 172.28.0.1   HTTP 206 GET /invoice-2026-12.exe HTTP/1.1 
    5   0.000057   172.28.0.1 → 172.28.0.2   TCP 66 80 → 47648 [ACK] Seq=1 Ack=141 Win=65536 Len=0 TSval=4291418864 TSecr=707269200
    6   0.000216   172.28.0.1 → 172.28.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000249   172.28.0.2 → 172.28.0.1   TCP 66 47648 → 80 [ACK] Seq=141 Ack=254 Win=64512 Len=0 TSval=707269200 TSecr=4291418864
    8   0.000273   172.28.0.1 → 172.28.0.2   HTTP 578 HTTP/1.1 200 OK 
    9   0.000280   172.28.0.2 → 172.28.0.1   TCP 66 47648 → 80 [ACK] Seq=141 Ack=766 Win=64512 Len=0 TSval=707269200 TSecr=4291418864
   10   0.006265   172.28.0.2 → 172.28.0.1   TCP 66 47648 → 80 [FIN, ACK] Seq=141 Ack=766 Win=64512 Len=0 TSval=707269206 TSecr=4291418864
   11   0.006309   172.28.0.1 → 172.28.0.2   TCP 66 80 → 47648 [FIN, ACK] Seq=766 Ack=142 Win=65536 Len=0 TSval=4291418870 TSecr=707269206
   12   0.006352   172.28.0.2 → 172.28.0.1   TCP 66 47648 → 80 [ACK] Seq=142 Ack=767 Win=64512 Len=0 TSval=707269206 TSecr=4291418870
   13   0.009097   172.28.0.2 → 172.28.0.1   TCP 74 48368 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707269209 TSecr=0 WS=1024
   14   0.009126   172.28.0.1 → 172.28.0.2   TCP 74 8080 → 48368 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291418873 TSecr=707269209 WS=1024
   15   0.009147   172.28.0.2 → 172.28.0.1   TCP 66 48368 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707269209 TSecr=4291418873
   16   0.009184   172.28.0.2 → 172.28.0.1   HTTP 201 GET /dl/update HTTP/1.1 
   17   0.009190   172.28.0.1 → 172.28.0.2   TCP 66 8080 → 48368 [ACK] Seq=1 Ack=136 Win=65536 Len=0 TSval=4291418873 TSecr=707269209
   18   0.009282   172.28.0.1 → 172.28.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.009316   172.28.0.2 → 172.28.0.1   TCP 66 48368 → 8080 [ACK] Seq=136 Ack=254 Win=64512 Len=0 TSval=707269209 TSecr=4291418873
   20   0.009340   172.28.0.1 → 172.28.0.2   HTTP 322 HTTP/1.1 200 OK 
   21   0.009351   172.28.0.2 → 172.28.0.1   TCP 66 48368 → 8080 [ACK] Seq=136 Ack=510 Win=64512 Len=0 TSval=707269209 TSecr=4291418873
   22   0.009747   172.28.0.2 → 172.28.0.1   TCP 66 48368 → 8080 [FIN, ACK] Seq=136 Ack=510 Win=64512 Len=0 TSval=707269210 TSecr=4291418873
   23   0.009794   172.28.0.1 → 172.28.0.2   TCP 66 8080 → 48368 [FIN, ACK] Seq=510 Ack=137 Win=65536 Len=0 TSval=4291418874 TSecr=707269210
   24   0.009828   172.28.0.2 → 172.28.0.1   TCP 66 48368 → 8080 [ACK] Seq=137 Ack=511 Win=64512 Len=0 TSval=707269210 TSecr=4291418874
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
  U->>S: wget .exe on 80, wget ELF on 8080
```

Rule 1092320 fires (twice). Lab capture with the real wget binary.

### References

- [GNU Wget manual](https://www.gnu.org/software/wget/manual/wget.html) — Wget identifies as "Wget/version"
- [T1204.001](https://attack.mitre.org/techniques/T1204/001/) — Malicious Link

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Wget/\"", "min": 2, "claim": "GNU Wget User-Agent Wget/<version>"},
  {"filter": "http.request.uri contains \"invoice-2026-12.exe\"", "min": 1, "claim": "PE download on TCP 80"},
  {"filter": "tcp.port == 8080 && http.request.uri contains \"/dl/update\"", "min": 1, "claim": "ELF download on the non-standard port 8080"},
  {"filter": "http.response.code == 200", "min": 2},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 24 frames (1..10000)
- PASS 'http.user_agent contains "Wget/"' matches 2 frame(s), expected 2..∞ [claim: GNU Wget User-Agent Wget/<version>]
- PASS 'http.request.uri contains "invoice-2026-12.exe"' matches 1 frame(s), expected 1..∞ [claim: PE download on TCP 80]
- PASS 'tcp.port == 8080 && http.request.uri contains "/dl/update"' matches 1 frame(s), expected 1..∞ [claim: ELF download on the non-standard port 8080]
- PASS 'http.response.code == 200' matches 2 frame(s), expected 2..∞
- PASS 'http' matches 4 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real wget, real server
- **Server/client:** nginx:1.27-alpine serving www/; GNU Wget from debian:12-slim (generator-image)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80 or tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/wget.sh victim attack` |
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

Generator output (last 3 lines of [`attack.generator.log`](attack.generator.log)):

```text
GNU Wget 1.21.3 built on linux-gnu.
2026-12-05 20:54:51 URL:http://victim/invoice-2026-12.exe [512/512] -> "invoice-2026-12.exe" [1]
2026-12-05 20:54:51 URL:http://victim:8080/dl/update [256/256] -> "update" [1]
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1204-wget`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
