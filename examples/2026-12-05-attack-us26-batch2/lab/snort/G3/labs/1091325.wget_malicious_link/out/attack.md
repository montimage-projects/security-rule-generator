# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:33Z; regenerate with: cyberlab doc <lab> attack.pcap -->

(mode attack) — GNU wget requests; a Windows executable link; files served.

| | |
|---|---|
| Mission | T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads |
| Standards | [T1204.001](https://attack.mitre.org/techniques/T1204/001/), [T1204](https://attack.mitre.org/techniques/T1204/) |
| Lab | `1091325.wget_malicious_link` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:32Z |
| Frames | 36 (ether, pcap) |
| Duration | 2.011318 seconds (first packet 2026-12-05 20:54:26.399123 UTC) |
| Size | 5732 bytes |
| SHA-256 | `6b3a2eb6e2b9cbe19cc5b7d1d1f76a40d665d0f31cf82e18d5cd4f36d72ca302` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.29.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.29.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.29.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.29.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "21 frames" --> n1
  n1 -- "15 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.2` | `3a:de:8f:0a:e8:63` | `generator` (built from `generator-image/`) | 21 | 15 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `b6:c0:70:c9:6f:dc` | `victim` (`nginx:1.27-alpine`) | 15 | 21 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

12 of 36 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 40868 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /invoice_2026-12.exe HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 1.007 s TCP 40874 → 80 [SYN]
  p0->>p1: [16] 1.007 s HTTP GET /dl/update HTTP/1.1
  p1-->>p0: [18] 1.007 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 1.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 2.010 s TCP 40876 → 80 [SYN]
  p0->>p1: [28] 2.010 s HTTP GET /docs/statement.pdf.exe HTTP/1.1
  p1-->>p0: [30] 2.010 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 2.011 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 24 more frame(s) not drawn, 24 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 30
  "HTTP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:36 bytes:5132
  ip                                     frames:36 bytes:5132
    tcp                                  frames:36 bytes:5132
      http                               frames:6 bytes:2345
        data                             frames:3 bytes:1734
          tcp.segments                   frames:3 bytes:1734
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                15 3309 bytes      21 1823 bytes      36 5132 bytes     0.000000000         2.0113
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 40868 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321629906 TSecr=0 WS=1024
    2   0.000027   172.29.0.1 → 172.29.0.2   TCP 74 80 → 40868 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684424223 TSecr=2321629906 WS=1024
    3   0.000043   172.29.0.2 → 172.29.0.1   TCP 66 40868 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321629906 TSecr=684424223
    4   0.000082   172.29.0.2 → 172.29.0.1   HTTP 206 GET /invoice_2026-12.exe HTTP/1.1 
    5   0.000086   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40868 [ACK] Seq=1 Ack=141 Win=65536 Len=0 TSval=684424223 TSecr=2321629906
    6   0.000193   172.29.0.1 → 172.29.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000211   172.29.0.2 → 172.29.0.1   TCP 66 40868 → 80 [ACK] Seq=141 Ack=254 Win=64512 Len=0 TSval=2321629906 TSecr=684424223
    8   0.000270   172.29.0.1 → 172.29.0.2   HTTP 578 HTTP/1.1 200 OK 
    9   0.000275   172.29.0.2 → 172.29.0.1   TCP 66 40868 → 80 [ACK] Seq=141 Ack=766 Win=64512 Len=0 TSval=2321629906 TSecr=684424223
   10   0.003509   172.29.0.2 → 172.29.0.1   TCP 66 40868 → 80 [FIN, ACK] Seq=141 Ack=766 Win=64512 Len=0 TSval=2321629910 TSecr=684424223
   11   0.003540   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40868 [FIN, ACK] Seq=766 Ack=142 Win=65536 Len=0 TSval=684424227 TSecr=2321629910
   12   0.003559   172.29.0.2 → 172.29.0.1   TCP 66 40868 → 80 [ACK] Seq=142 Ack=767 Win=64512 Len=0 TSval=2321629910 TSecr=684424227
   13   1.006510   172.29.0.2 → 172.29.0.1   TCP 74 40874 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321630913 TSecr=0 WS=1024
   14   1.006541   172.29.0.1 → 172.29.0.2   TCP 74 80 → 40874 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684425230 TSecr=2321630913 WS=1024
   15   1.006559   172.29.0.2 → 172.29.0.1   TCP 66 40874 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321630913 TSecr=684425230
   16   1.006596   172.29.0.2 → 172.29.0.1   HTTP 196 GET /dl/update HTTP/1.1 
   17   1.006601   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40874 [ACK] Seq=1 Ack=131 Win=65536 Len=0 TSval=684425230 TSecr=2321630913
   18   1.006707   172.29.0.1 → 172.29.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   1.006722   172.29.0.2 → 172.29.0.1   TCP 66 40874 → 80 [ACK] Seq=131 Ack=254 Win=64512 Len=0 TSval=2321630913 TSecr=684425230
   20   1.006800   172.29.0.1 → 172.29.0.2   HTTP 578 HTTP/1.1 200 OK 
   21   1.006804   172.29.0.2 → 172.29.0.1   TCP 66 40874 → 80 [ACK] Seq=131 Ack=766 Win=64512 Len=0 TSval=2321630913 TSecr=684425230
   22   1.007077   172.29.0.2 → 172.29.0.1   TCP 66 40874 → 80 [FIN, ACK] Seq=131 Ack=766 Win=64512 Len=0 TSval=2321630913 TSecr=684425230
   23   1.007096   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40874 [FIN, ACK] Seq=766 Ack=132 Win=65536 Len=0 TSval=684425230 TSecr=2321630913
   24   1.007106   172.29.0.2 → 172.29.0.1   TCP 66 40874 → 80 [ACK] Seq=132 Ack=767 Win=64512 Len=0 TSval=2321630913 TSecr=684425230
   25   2.010265   172.29.0.2 → 172.29.0.1   TCP 74 40876 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321631916 TSecr=0 WS=1024
   26   2.010282   172.29.0.1 → 172.29.0.2   TCP 74 80 → 40876 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684426233 TSecr=2321631916 WS=1024
   27   2.010293   172.29.0.2 → 172.29.0.1   TCP 66 40876 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321631916 TSecr=684426233
   28   2.010316   172.29.0.2 → 172.29.0.1   HTTP 209 GET /docs/statement.pdf.exe HTTP/1.1 
   29   2.010318   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40876 [ACK] Seq=1 Ack=144 Win=65536 Len=0 TSval=684426233 TSecr=2321631916
   30   2.010444   172.29.0.1 → 172.29.0.2   TCP 319 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   2.010459   172.29.0.2 → 172.29.0.1   TCP 66 40876 → 80 [ACK] Seq=144 Ack=254 Win=64512 Len=0 TSval=2321631917 TSecr=684426234
   32   2.010918   172.29.0.1 → 172.29.0.2   HTTP 578 HTTP/1.1 200 OK 
   33   2.010927   172.29.0.2 → 172.29.0.1   TCP 66 40876 → 80 [ACK] Seq=144 Ack=766 Win=64512 Len=0 TSval=2321631917 TSecr=684426234
   34   2.011279   172.29.0.2 → 172.29.0.1   TCP 66 40876 → 80 [FIN, ACK] Seq=144 Ack=766 Win=64512 Len=0 TSval=2321631917 TSecr=684426234
   35   2.011306   172.29.0.1 → 172.29.0.2   TCP 66 80 → 40876 [FIN, ACK] Seq=766 Ack=145 Win=65536 Len=0 TSval=684426234 TSecr=2321631917
   36   2.011318   172.29.0.2 → 172.29.0.1   TCP 66 40876 → 80 [ACK] Seq=145 Ack=767 Win=64512 Len=0 TSval=2321631917 TSecr=684426234
```

</details>

## Mechanism: T1204.001 malicious link fetched with GNU wget (Windows PE and ELF placeholders) and benign downloads

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real GNU wget (alpine package) follows links to an inert 512-byte "MZ" placeholder named like an invoice and an inert ELF placeholder; benign: wget fetching html/tar.gz/pdf, curl and a browser User-Agent fetching the same .exe.

### In this trace

_`mechanism.md` has no `## attack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Wget/\"", "min": 3, "claim": "GNU wget requests"},
  {"filter": "http.request.uri contains \".exe\"", "min": 1, "claim": "a Windows executable link"},
  {"filter": "http.response.code == 200", "min": 3, "claim": "files served"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 36 frames (1..20000)
- PASS 'http.user_agent contains "Wget/"' matches 3 frame(s), expected 3..∞ [claim: GNU wget requests]
- PASS 'http.request.uri contains ".exe"' matches 2 frame(s), expected 1..∞ [claim: a Windows executable link]
- PASS 'http.response.code == 200' matches 3 frame(s), expected 3..∞ [claim: files served]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real client and server, real framing
- **Server/client:** victim nginx:1.27-alpine (www/ holds the placeholders); generator alpine:3.22 with GNU wget, curl, python3
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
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

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091325.wget_malicious_link`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
