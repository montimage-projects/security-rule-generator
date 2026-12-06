# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:33Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | application-layer HTTP DoS lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `http_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:59:32Z |
| Frames | 192 (ether, pcap) |
| Duration | 7.093772 seconds (first packet 2026-12-05 20:59:20.435557 UTC) |
| Size | 31024 bytes |
| SHA-256 | `15461c25f2ed23f5ecf487c4a9ee7aaf36b256facc4ca816a1a801fb74c64791` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.3`** (lab service `generator`, `g1suri-dosgen:test`) talks to **Server `198.51.100.2`** (lab service `victim`, `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.3<br/>service generator<br/>g1suri-dosgen:test"]
    n1["Server<br/>198.51.100.2<br/>service victim<br/>nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "112 frames" --> n1
  n1 -- "80 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `06:98:c6:bf:2b:d7` | `generator` (`g1suri-dosgen:test`) | 112 | 80 | Docker, while the lab ran |
| Server | `198.51.100.2` | `ca:c1:ef:6d:1d:3a` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 80 | 112 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.2` (`victim`), `198.51.100.3` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Service Exhaustion Flood (slowloris, slowhttptest) |
| ATT&CK technique | [T1499.003](https://attack.mitre.org/techniques/T1499/003/) | Application Exhaustion Flood (GoldenEye, HULK) (chosen by description) |
| Weakness (CWE) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | — |
| Attack pattern (CAPEC) | [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) | / |
| Attack pattern (CAPEC) | [CAPEC-488](https://capec.mitre.org/data/definitions/488.html) | / |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | . |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** each tool run for a bounded time (12-22 s) at pinned versions (debian pkg slowhttptest 1.8.2; gkbrk/jseidl/grafov pinned commits). Short, capture-safe.

## What it contains

- **Protocol:** cleartext HTTP/1.1 on TCP 80.
- **Made for:** security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe http.
- **Mission scope:** slowloris (gkbrk), slowhttptest (shekyan), GoldenEye (jseidl), HULK (grafov) HTTP floods against one nginx victim on a TEST-NET /27; T1499.002 (slow) and T1499.003 (application exhaustion).

### Exchange

30 of 192 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 49936 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.007 s TCP 49940 → 80 [SYN]
  p0->>p1: [16] 0.007 s HTTP GET /index.html?page=1 HTTP/1.1
  p1-->>p0: [18] 0.007 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 1.012 s TCP 49948 → 80 [SYN]
  p0->>p1: [28] 1.012 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 1.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 1.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 1.017 s TCP 49952 → 80 [SYN]
  p0->>p1: [40] 1.017 s HTTP GET /index.html?page=2 HTTP/1.1
  p1-->>p0: [42] 1.017 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 1.017 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 2.025 s TCP 58876 → 80 [SYN]
  p0->>p1: [52] 2.025 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 2.025 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 2.025 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 2.032 s TCP 58886 → 80 [SYN]
  p0->>p1: [64] 2.032 s HTTP GET /index.html?page=3 HTTP/1.1
  p1-->>p0: [66] 2.032 s TCP HTTP/1.1 200 OK
  p1-->>p0: [68] 2.032 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [73] 3.038 s TCP 58890 → 80 [SYN]
  p0->>p1: [76] 3.038 s HTTP GET / HTTP/1.1
  p1-->>p0: [78] 3.038 s TCP HTTP/1.1 200 OK
  p1-->>p0: [80] 3.038 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [85] 3.043 s TCP 58898 → 80 [SYN]
  p0->>p1: [88] 3.043 s HTTP GET /index.html?page=4 HTTP/1.1
  Note over p0,p1: 162 more frame(s) not drawn, 128 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7"]
  y-axis "frames"
  bar [24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 24, 0, 24]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 160
  "HTTP" : 32
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:192 bytes:27928
  ip                                     frames:192 bytes:27928
    tcp                                  frames:192 bytes:27928
      http                               frames:32 bytes:13304
        data-text-lines                  frames:16 bytes:10896
          tcp.segments                   frames:16 bytes:10896
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2              80 19 kB         112 8872 bytes     192 27 kB         0.000000000         7.0938
```

Packets (first 40 of 192) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 49936 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844896320 TSecr=0 WS=1024
    2   0.000012 198.51.100.2 → 198.51.100.3 TCP 74 80 → 49936 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630846583 TSecr=3844896320 WS=1024
    3   0.000023 198.51.100.3 → 198.51.100.2 TCP 66 49936 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844896321 TSecr=3630846583
    4   0.000052 198.51.100.3 → 198.51.100.2 HTTP 142 GET / HTTP/1.1 
    5   0.000054 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49936 [ACK] Seq=1 Ack=77 Win=65536 Len=0 TSval=3630846583 TSecr=3844896321
    6   0.000247 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000277 198.51.100.3 → 198.51.100.2 TCP 66 49936 → 80 [ACK] Seq=77 Ack=239 Win=64512 Len=0 TSval=3844896321 TSecr=3630846583
    8   0.000304 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000316 198.51.100.3 → 198.51.100.2 TCP 66 49936 → 80 [ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844896321 TSecr=3630846583
   10   0.000356 198.51.100.3 → 198.51.100.2 TCP 66 49936 → 80 [FIN, ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844896321 TSecr=3630846583
   11   0.000377 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49936 [FIN, ACK] Seq=854 Ack=78 Win=65536 Len=0 TSval=3630846583 TSecr=3844896321
   12   0.000396 198.51.100.3 → 198.51.100.2 TCP 66 49936 → 80 [ACK] Seq=78 Ack=855 Win=64512 Len=0 TSval=3844896321 TSecr=3630846583
   13   0.006537 198.51.100.3 → 198.51.100.2 TCP 74 49940 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844896327 TSecr=0 WS=1024
   14   0.006564 198.51.100.2 → 198.51.100.3 TCP 74 80 → 49940 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630846589 TSecr=3844896327 WS=1024
   15   0.006582 198.51.100.3 → 198.51.100.2 TCP 66 49940 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844896327 TSecr=3630846589
   16   0.006633 198.51.100.3 → 198.51.100.2 HTTP 159 GET /index.html?page=1 HTTP/1.1 
   17   0.006640 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49940 [ACK] Seq=1 Ack=94 Win=65536 Len=0 TSval=3630846589 TSecr=3844896327
   18   0.006713 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.006732 198.51.100.3 → 198.51.100.2 TCP 66 49940 → 80 [ACK] Seq=94 Ack=239 Win=64512 Len=0 TSval=3844896327 TSecr=3630846589
   20   0.006750 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   0.006755 198.51.100.3 → 198.51.100.2 TCP 66 49940 → 80 [ACK] Seq=94 Ack=854 Win=64512 Len=0 TSval=3844896327 TSecr=3630846589
   22   0.006829 198.51.100.3 → 198.51.100.2 TCP 66 49940 → 80 [FIN, ACK] Seq=94 Ack=854 Win=64512 Len=0 TSval=3844896327 TSecr=3630846589
   23   0.006855 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49940 [FIN, ACK] Seq=854 Ack=95 Win=65536 Len=0 TSval=3630846589 TSecr=3844896327
   24   0.006871 198.51.100.3 → 198.51.100.2 TCP 66 49940 → 80 [ACK] Seq=95 Ack=855 Win=64512 Len=0 TSval=3844896327 TSecr=3630846589
   25   1.012068 198.51.100.3 → 198.51.100.2 TCP 74 49948 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844897333 TSecr=0 WS=1024
   26   1.012087 198.51.100.2 → 198.51.100.3 TCP 74 80 → 49948 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630847595 TSecr=3844897333 WS=1024
   27   1.012098 198.51.100.3 → 198.51.100.2 TCP 66 49948 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844897333 TSecr=3630847595
   28   1.012128 198.51.100.3 → 198.51.100.2 HTTP 142 GET / HTTP/1.1 
   29   1.012130 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49948 [ACK] Seq=1 Ack=77 Win=65536 Len=0 TSval=3630847595 TSecr=3844897333
   30   1.012258 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   1.012286 198.51.100.3 → 198.51.100.2 TCP 66 49948 → 80 [ACK] Seq=77 Ack=239 Win=64512 Len=0 TSval=3844897333 TSecr=3630847595
   32   1.012302 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   33   1.012309 198.51.100.3 → 198.51.100.2 TCP 66 49948 → 80 [ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844897333 TSecr=3630847595
   34   1.012366 198.51.100.3 → 198.51.100.2 TCP 66 49948 → 80 [FIN, ACK] Seq=77 Ack=854 Win=64512 Len=0 TSval=3844897333 TSecr=3630847595
   35   1.012395 198.51.100.2 → 198.51.100.3 TCP 66 80 → 49948 [FIN, ACK] Seq=854 Ack=78 Win=65536 Len=0 TSval=3630847595 TSecr=3844897333
   36   1.012416 198.51.100.3 → 198.51.100.2 TCP 66 49948 → 80 [ACK] Seq=78 Ack=855 Win=64512 Len=0 TSval=3844897333 TSecr=3630847595
   37   1.016618 198.51.100.3 → 198.51.100.2 TCP 74 49952 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844897337 TSecr=0 WS=1024
   38   1.016644 198.51.100.2 → 198.51.100.3 TCP 74 80 → 49952 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630847599 TSecr=3844897337 WS=1024
   39   1.016657 198.51.100.3 → 198.51.100.2 TCP 66 49952 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844897337 TSecr=3630847599
   40   1.016688 198.51.100.3 → 198.51.100.2 HTTP 159 GET /index.html?page=2 HTTP/1.1
… 152 more
```

</details>

## Mechanism: Application-layer HTTP DoS lab

198.51.100.3 (generator) runs each tool against 198.51.100.2 (nginx). Capture in victim netns (tcp port 80).

slowloris holds many connections open with partial 'X-a:' headers; slowhttptest -H dribbles X- headers after a request carrying 'Referer: TESTING_PURPOSES_ONLY'; GoldenEye and HULK send high-rate GET/POST floods with no-cache Cache-Control and randomised query strings/user-agents.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002, T1499.003 (attack.mitre.org), fetched this run.
- Tool sources: gkbrk/slowloris, shekyan/slowhttptest, jseidl/GoldenEye, grafov/hulk (pinned commits).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 1, "claim": "ordinary benign GETs"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2", "max": 40, "claim": "benign below flood connection count"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 192 frames (1..60000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 16 frame(s), expected 1..∞ [claim: ordinary benign GETs]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2' matches 16 frame(s), expected 0..40 [claim: benign below flood connection count]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real tool timing/framing and a real nginx victim.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/http_driver.sh benign 198.51.100.2` |
| victim | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `g1suri-dosgen:test` | `sha256:981c0f2a0db8` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `46af9a63f4198870…` | same |
| [`http_driver.sh`](../http_driver.sh) | `03cb436378cbb7dc…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
http_driver mode=benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
