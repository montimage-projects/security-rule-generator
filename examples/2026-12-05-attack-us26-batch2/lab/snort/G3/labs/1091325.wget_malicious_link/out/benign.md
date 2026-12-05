# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:47Z; regenerate with: cyberlab doc <lab> benign.pcap -->

(mode benign) — HTTP downloads; wget fetching non-executables; curl fetching the .exe.

| | |
|---|---|
| Mission | T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads |
| Standards | [T1204.001](https://attack.mitre.org/techniques/T1204/001/), [T1204](https://attack.mitre.org/techniques/T1204/) |
| Lab | `1091325.wget_malicious_link` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:47Z |
| Frames | 61 (ether, pcap) |
| Duration | 4.104318 seconds (first packet 2026-12-05 20:54:38.871204 UTC) |
| Size | 9151 bytes |
| SHA-256 | `42cd0dd49546b22a4867982ea8abf962485ab185978952a08750f5622339a9b3` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.29.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.29.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.29.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.29.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "35 frames" --> n1
  n1 -- "26 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.29.0.2` | `92:65:87:76:7a:75` | `generator` (built from `generator-image/`) | 35 | 26 | Docker, while the lab ran |
| Server | `172.29.0.1` | `a6:c9:da:cb:fc:75` | `victim` (`nginx:1.27-alpine`) | 26 | 35 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | User Execution: Malicious Link and |
| ATT&CK technique | [T1204](https://attack.mitre.org/techniques/T1204/) | (attack.mitre.org, fetched 2026-12-05) |
| Other | — | GNU wget src/http.c (User-Agent "Wget/<version>", mirror/wget on GitHub, fetched 2026-12-05) |
| Other | — | ET Open 2019747/2030244 (Wget User-Agent fetching payloads) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** real GNU wget (alpine package) follows links to an inert 512-byte "MZ" placeholder named like an invoice and an inert ELF placeholder; benign: wget fetching html/tar.gz/pdf, curl and a browser User-Agent fetching the same .exe

## What it contains

- **Protocol:** HTTP on TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091325, 1091326
- **Mission scope:** lab traces for Snort 3 rule(s) 1091325, 1091326 (issue #91 batch 2, group G3)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

20 of 61 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.29.0.2
  participant p1 as Server<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 42704 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 1.007 s TCP 42720 → 80 [SYN]
  p0->>p1: [16] 1.007 s HTTP GET /pkg/tools-1.2.tar.gz HTTP/1.1
  p1-->>p0: [18] 1.007 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 1.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 2.010 s TCP 42730 → 80 [SYN]
  p0->>p1: [28] 2.010 s HTTP GET /docs/manual.pdf HTTP/1.1
  p1-->>p0: [30] 2.010 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 2.011 s HTTP HTTP/1.1 200 OK  (application/pdf)
  p0->>p1: [37] 3.020 s TCP 48966 → 80 [SYN]
  p0->>p1: [40] 3.020 s HTTP GET /invoice_2026-12.exe HTTP/1.1
  p1-->>p0: [42] 3.020 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 3.020 s HTTP HTTP/1.1 200 OK
  p0->>p1: [49] 4.104 s TCP 48974 → 80 [SYN]
  p0->>p1: [52] 4.104 s HTTP GET /dl/update HTTP/1.1
  p1-->>p0: [54] 4.104 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 4.104 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 41 more frame(s) not drawn, 41 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 51
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:61 bytes:8151
  ip                                     frames:61 bytes:8151
    tcp                                  frames:61 bytes:8151
      http                               frames:10 bytes:3471
        data-text-lines                  frames:1 bytes:134
          tcp.segments                   frames:1 bytes:134
        data                             frames:3 bytes:1734
          tcp.segments                   frames:3 bytes:1734
        media                            frames:1 bytes:568
          tcp.segments                   frames:1 bytes:568
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                26 5096 bytes      35 3055 bytes      61 8151 bytes     0.000000000         4.1043
```

Packets (first 40 of 61) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 42704 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321642378 TSecr=0 WS=1024
    2   0.000028   172.29.0.1 → 172.29.0.2   TCP 74 80 → 42704 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684436695 TSecr=2321642378 WS=1024
    3   0.000047   172.29.0.2 → 172.29.0.1   TCP 66 42704 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321642378 TSecr=684436695
    4   0.000096   172.29.0.2 → 172.29.0.1   HTTP 197 GET /index.html HTTP/1.1 
    5   0.000102   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42704 [ACK] Seq=1 Ack=132 Win=65536 Len=0 TSval=684436695 TSecr=2321642378
    6   0.000213   172.29.0.1 → 172.29.0.2   TCP 302 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000230   172.29.0.2 → 172.29.0.1   TCP 66 42704 → 80 [ACK] Seq=132 Ack=237 Win=64512 Len=0 TSval=2321642378 TSecr=684436695
    8   0.000682   172.29.0.1 → 172.29.0.2   HTTP 134 HTTP/1.1 200 OK  (text/html)
    9   0.000713   172.29.0.2 → 172.29.0.1   TCP 66 42704 → 80 [ACK] Seq=132 Ack=305 Win=64512 Len=0 TSval=2321642379 TSecr=684436696
   10   0.003219   172.29.0.2 → 172.29.0.1   TCP 66 42704 → 80 [FIN, ACK] Seq=132 Ack=305 Win=64512 Len=0 TSval=2321642381 TSecr=684436696
   11   0.003276   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42704 [FIN, ACK] Seq=305 Ack=133 Win=65536 Len=0 TSval=684436698 TSecr=2321642381
   12   0.003317   172.29.0.2 → 172.29.0.1   TCP 66 42704 → 80 [ACK] Seq=133 Ack=306 Win=64512 Len=0 TSval=2321642381 TSecr=684436698
   13   1.006581   172.29.0.2 → 172.29.0.1   TCP 74 42720 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321643385 TSecr=0 WS=1024
   14   1.006599   172.29.0.1 → 172.29.0.2   TCP 74 80 → 42720 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684437702 TSecr=2321643385 WS=1024
   15   1.006611   172.29.0.2 → 172.29.0.1   TCP 66 42720 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321643385 TSecr=684437702
   16   1.006633   172.29.0.2 → 172.29.0.1   HTTP 207 GET /pkg/tools-1.2.tar.gz HTTP/1.1 
   17   1.006636   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42720 [ACK] Seq=1 Ack=142 Win=65536 Len=0 TSval=684437702 TSecr=2321643385
   18   1.006759   172.29.0.1 → 172.29.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   1.006775   172.29.0.2 → 172.29.0.1   TCP 66 42720 → 80 [ACK] Seq=142 Ack=254 Win=64512 Len=0 TSval=2321643385 TSecr=684437702
   20   1.007271   172.29.0.1 → 172.29.0.2   HTTP 578 HTTP/1.1 200 OK 
   21   1.007292   172.29.0.2 → 172.29.0.1   TCP 66 42720 → 80 [ACK] Seq=142 Ack=766 Win=64512 Len=0 TSval=2321643385 TSecr=684437702
   22   1.007522   172.29.0.2 → 172.29.0.1   TCP 66 42720 → 80 [FIN, ACK] Seq=142 Ack=766 Win=64512 Len=0 TSval=2321643386 TSecr=684437702
   23   1.007540   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42720 [FIN, ACK] Seq=766 Ack=143 Win=65536 Len=0 TSval=684437703 TSecr=2321643386
   24   1.007551   172.29.0.2 → 172.29.0.1   TCP 66 42720 → 80 [ACK] Seq=143 Ack=767 Win=64512 Len=0 TSval=2321643386 TSecr=684437703
   25   2.010037   172.29.0.2 → 172.29.0.1   TCP 74 42730 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321644388 TSecr=0 WS=1024
   26   2.010059   172.29.0.1 → 172.29.0.2   TCP 74 80 → 42730 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684438705 TSecr=2321644388 WS=1024
   27   2.010071   172.29.0.2 → 172.29.0.1   TCP 66 42730 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321644388 TSecr=684438705
   28   2.010097   172.29.0.2 → 172.29.0.1   HTTP 202 GET /docs/manual.pdf HTTP/1.1 
   29   2.010102   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42730 [ACK] Seq=1 Ack=137 Win=65536 Len=0 TSval=684438705 TSecr=2321644388
   30   2.010226   172.29.0.1 → 172.29.0.2   TCP 310 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   2.010244   172.29.0.2 → 172.29.0.1   TCP 66 42730 → 80 [ACK] Seq=137 Ack=245 Win=64512 Len=0 TSval=2321644388 TSecr=684438705
   32   2.010719   172.29.0.1 → 172.29.0.2   HTTP 568 HTTP/1.1 200 OK  (application/pdf)
   33   2.010734   172.29.0.2 → 172.29.0.1   TCP 66 42730 → 80 [ACK] Seq=137 Ack=747 Win=64512 Len=0 TSval=2321644389 TSecr=684438706
   34   2.011053   172.29.0.2 → 172.29.0.1   TCP 66 42730 → 80 [FIN, ACK] Seq=137 Ack=747 Win=64512 Len=0 TSval=2321644389 TSecr=684438706
   35   2.011086   172.29.0.1 → 172.29.0.2   TCP 66 80 → 42730 [FIN, ACK] Seq=747 Ack=138 Win=65536 Len=0 TSval=684438706 TSecr=2321644389
   36   2.011101   172.29.0.2 → 172.29.0.1   TCP 66 42730 → 80 [ACK] Seq=138 Ack=748 Win=64512 Len=0 TSval=2321644389 TSecr=684438706
   37   3.019638   172.29.0.2 → 172.29.0.1   TCP 74 48966 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321645398 TSecr=0 WS=1024
   38   3.019675   172.29.0.1 → 172.29.0.2   TCP 74 80 → 48966 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684439715 TSecr=2321645398 WS=1024
   39   3.019701   172.29.0.2 → 172.29.0.1   TCP 66 48966 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321645398 TSecr=684439715
   40   3.019774   172.29.0.2 → 172.29.0.1   HTTP 155 GET /invoice_2026-12.exe HTTP/1.1
… 21 more
```

</details>

## Mechanism: T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real GNU wget (alpine package) follows links to an inert 512-byte "MZ" placeholder named like an invoice and an inert ELF placeholder; benign: wget fetching html/tar.gz/pdf, curl and a browser User-Agent fetching the same .exe.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 5, "claim": "HTTP downloads"},
  {"filter": "http.user_agent contains \"Wget/\"", "min": 3, "claim": "wget fetching non-executables"},
  {"filter": "http.user_agent contains \"curl/\"", "min": 1, "claim": "curl fetching the .exe"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 61 frames (1..20000)
- PASS 'http.request' matches 5 frame(s), expected 5..∞ [claim: HTTP downloads]
- PASS 'http.user_agent contains "Wget/"' matches 3 frame(s), expected 3..∞ [claim: wget fetching non-executables]
- PASS 'http.user_agent contains "curl/"' matches 1 frame(s), expected 1..∞ [claim: curl fetching the .exe]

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

- **Generator:** lab — real client and server, real framing
- **Server/client:** victim nginx:1.27-alpine (www/ holds the placeholders); generator alpine:3.22 with GNU wget, curl, python3
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/run.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `cyberlab-g3-1091325-wget-generator:latest` | `sha256:c17222af0075` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `alpine:3.22` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `f4dac5f1bcee7606…` | same |
| [`gen/run.sh`](../gen/run.sh) | `9afb2f56efb48afa…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `d949023a72a876ee…` | same |
| [`www/index.html`](../www/index.html) | `8c94d47457fe0cc7…` | same |
| [`www/invoice_2026-12.exe`](../www/invoice_2026-12.exe) | `a5b8697c566fe911…` | same |
| [`www/dl/update`](../www/dl/update) | `02f666f6689af9da…` | same |
| [`www/docs/manual.pdf`](../www/docs/manual.pdf) | `0f820d8ae24d6c84…` | same |
| [`www/docs/statement.pdf.exe`](../www/docs/statement.pdf.exe) | `a5b8697c566fe911…` | same |
| [`www/pkg/tools-1.2.tar.gz`](../www/pkg/tools-1.2.tar.gz) | `2471e5330dd22e84…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091325.wget_malicious_link`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
