# slowloris.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:54:53Z; regenerate with: cyberlab doc <lab> slowloris.pcap -->

, slowhttptest.pcap, goldeneye.pcap, hulk.pcap, benign.pcap.

| | |
|---|---|
| Mission | application-layer HTTP DoS lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `http_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:52Z |
| Frames | 3352 (ether, pcap) |
| Duration | 15.971863 seconds (first packet 2026-12-05 20:54:32.012333 UTC) |
| Size | 309770 bytes |
| SHA-256 | `2a2c789c6515d35fdd3d3d60f3f9f5009b847143d14659b7719420e1bc733e8e` |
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
  n0 -- "1796 frames" --> n1
  n1 -- "1556 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `f2:0b:c9:b1:9d:c6` | `generator` (`g1suri-dosgen:test`) | 1796 | 1556 | Docker, while the lab ran |
| Server | `198.51.100.2` | `4e:3a:29:d5:27:cc` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 1556 | 1796 | Docker, while the lab ran |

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

30 of 3352 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 48838 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP GET /?1222 HTTP/1.1
  p0->>p1: [6] 0.000 s TCP GET /?1222 HTTP/1.1
  p0->>p1: [8] 0.000 s TCP GET /?1222 HTTP/1.1
  p0->>p1: [10] 0.000 s TCP 48840 → 80 [SYN]
  p0->>p1: [13] 0.000 s TCP GET /?1287 HTTP/1.1
  p0->>p1: [15] 0.000 s TCP GET /?1287 HTTP/1.1
  p0->>p1: [17] 0.000 s TCP GET /?1287 HTTP/1.1
  p0->>p1: [19] 0.000 s TCP 48854 → 80 [SYN]
  p0->>p1: [22] 0.000 s TCP GET /?1812 HTTP/1.1
  p0->>p1: [24] 0.000 s TCP GET /?1812 HTTP/1.1
  p0->>p1: [26] 0.000 s TCP GET /?1812 HTTP/1.1
  p0->>p1: [28] 0.000 s TCP 48864 → 80 [SYN]
  p0->>p1: [31] 0.000 s TCP GET /?794 HTTP/1.1
  p0->>p1: [33] 0.000 s TCP GET /?794 HTTP/1.1
  p0->>p1: [35] 0.000 s TCP GET /?794 HTTP/1.1
  p0->>p1: [37] 0.000 s TCP 48872 → 80 [SYN]
  p0->>p1: [40] 0.000 s TCP GET /?1814 HTTP/1.1
  p0->>p1: [42] 0.000 s TCP GET /?1814 HTTP/1.1
  p0->>p1: [44] 0.000 s TCP GET /?1814 HTTP/1.1
  p0->>p1: [46] 0.000 s TCP 48888 → 80 [SYN]
  p0->>p1: [49] 0.001 s TCP GET /?109 HTTP/1.1
  p0->>p1: [51] 0.001 s TCP GET /?109 HTTP/1.1
  p0->>p1: [53] 0.001 s TCP GET /?109 HTTP/1.1
  p0->>p1: [55] 0.001 s TCP 48904 → 80 [SYN]
  p0->>p1: [58] 0.001 s TCP GET /?1986 HTTP/1.1
  p0->>p1: [60] 0.001 s TCP GET /?1986 HTTP/1.1
  p0->>p1: [62] 0.001 s TCP GET /?1986 HTTP/1.1
  p0->>p1: [64] 0.001 s TCP 48910 → 80 [SYN]
  p0->>p1: [67] 0.001 s TCP GET /?798 HTTP/1.1
  Note over p0,p1: 3322 more frame(s) not drawn, 1916 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15"]
  y-axis "frames"
  bar [1312, 0, 240, 0, 240, 0, 240, 0, 240, 0, 240, 0, 240, 0, 240, 360]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3352
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:3352 bytes:256114
  ip                                     frames:3352 bytes:256114
    tcp                                  frames:3352 bytes:256114
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2            1556 103 kB       1796 152 kB       3352 256 kB        0.000000000        15.9719
```

Packets (first 40 of 3352) (`tshark -n -r slowloris.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 48838 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844607897 TSecr=0 WS=1024
    2   0.000017 198.51.100.2 → 198.51.100.3 TCP 74 80 → 48838 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630558159 TSecr=3844607897 WS=1024
    3   0.000027 198.51.100.3 → 198.51.100.2 TCP 66 48838 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844607897 TSecr=3630558159
    4   0.000290 198.51.100.3 → 198.51.100.2 TCP 87 GET /?1222 HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000296 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48838 [ACK] Seq=1 Ack=22 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
    6   0.000305 198.51.100.3 → 198.51.100.2 TCP 201 GET /?1222 HTTP/1.1  [TCP segment of a reassembled PDU]
    7   0.000307 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48838 [ACK] Seq=1 Ack=157 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
    8   0.000312 198.51.100.3 → 198.51.100.2 TCP 99 GET /?1222 HTTP/1.1  [TCP segment of a reassembled PDU]
    9   0.000314 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48838 [ACK] Seq=1 Ack=190 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   10   0.000335 198.51.100.3 → 198.51.100.2 TCP 74 48840 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844607898 TSecr=0 WS=1024
   11   0.000340 198.51.100.2 → 198.51.100.3 TCP 74 80 → 48840 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630558160 TSecr=3844607898 WS=1024
   12   0.000344 198.51.100.3 → 198.51.100.2 TCP 66 48840 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844607898 TSecr=3630558160
   13   0.000355 198.51.100.3 → 198.51.100.2 TCP 87 GET /?1287 HTTP/1.1  [TCP segment of a reassembled PDU]
   14   0.000357 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48840 [ACK] Seq=1 Ack=22 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   15   0.000362 198.51.100.3 → 198.51.100.2 TCP 201 GET /?1287 HTTP/1.1  [TCP segment of a reassembled PDU]
   16   0.000363 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48840 [ACK] Seq=1 Ack=157 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   17   0.000368 198.51.100.3 → 198.51.100.2 TCP 99 GET /?1287 HTTP/1.1  [TCP segment of a reassembled PDU]
   18   0.000368 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48840 [ACK] Seq=1 Ack=190 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   19   0.000380 198.51.100.3 → 198.51.100.2 TCP 74 48854 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844607898 TSecr=0 WS=1024
   20   0.000383 198.51.100.2 → 198.51.100.3 TCP 74 80 → 48854 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630558160 TSecr=3844607898 WS=1024
   21   0.000386 198.51.100.3 → 198.51.100.2 TCP 66 48854 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844607898 TSecr=3630558160
   22   0.000395 198.51.100.3 → 198.51.100.2 TCP 87 GET /?1812 HTTP/1.1  [TCP segment of a reassembled PDU]
   23   0.000396 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48854 [ACK] Seq=1 Ack=22 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   24   0.000402 198.51.100.3 → 198.51.100.2 TCP 201 GET /?1812 HTTP/1.1  [TCP segment of a reassembled PDU]
   25   0.000403 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48854 [ACK] Seq=1 Ack=157 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   26   0.000408 198.51.100.3 → 198.51.100.2 TCP 99 GET /?1812 HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.000408 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48854 [ACK] Seq=1 Ack=190 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   28   0.000419 198.51.100.3 → 198.51.100.2 TCP 74 48864 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844607898 TSecr=0 WS=1024
   29   0.000422 198.51.100.2 → 198.51.100.3 TCP 74 80 → 48864 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630558160 TSecr=3844607898 WS=1024
   30   0.000426 198.51.100.3 → 198.51.100.2 TCP 66 48864 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844607898 TSecr=3630558160
   31   0.000434 198.51.100.3 → 198.51.100.2 TCP 86 GET /?794 HTTP/1.1  [TCP segment of a reassembled PDU]
   32   0.000435 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48864 [ACK] Seq=1 Ack=21 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   33   0.000440 198.51.100.3 → 198.51.100.2 TCP 201 GET /?794 HTTP/1.1  [TCP segment of a reassembled PDU]
   34   0.000441 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48864 [ACK] Seq=1 Ack=156 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   35   0.000446 198.51.100.3 → 198.51.100.2 TCP 99 GET /?794 HTTP/1.1  [TCP segment of a reassembled PDU]
   36   0.000447 198.51.100.2 → 198.51.100.3 TCP 66 80 → 48864 [ACK] Seq=1 Ack=189 Win=65536 Len=0 TSval=3630558160 TSecr=3844607898
   37   0.000457 198.51.100.3 → 198.51.100.2 TCP 74 48872 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844607898 TSecr=0 WS=1024
   38   0.000461 198.51.100.2 → 198.51.100.3 TCP 74 80 → 48872 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630558160 TSecr=3844607898 WS=1024
   39   0.000465 198.51.100.3 → 198.51.100.2 TCP 66 48872 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844607898 TSecr=3630558160
   40   0.000473 198.51.100.3 → 198.51.100.2 TCP 87 GET /?1814 HTTP/1.1  [TCP segment of a reassembled PDU]
… 3312 more
```

</details>

## Mechanism: Application-layer HTTP DoS lab

198.51.100.3 (generator) runs each tool against 198.51.100.2 (nginx). Capture in victim netns (tcp port 80).

slowloris holds many connections open with partial 'X-a:' headers; slowhttptest -H dribbles X- headers after a request carrying 'Referer: TESTING_PURPOSES_ONLY'; GoldenEye and HULK send high-rate GET/POST floods with no-cache Cache-Control and randomised query strings/user-agents.

### In this trace

_`mechanism.md` has no `## slowloris.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002, T1499.003 (attack.mitre.org), fetched this run.
- Tool sources: gkbrk/slowloris, shekyan/slowhttptest, jseidl/GoldenEye, grafov/hulk (pinned commits).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80", "min": 60, "claim": "many half-open slowloris connections (>=60 SYNs)"},
  {"filter": "tcp matches \"X-a:\"", "min": 50, "claim": "repeated slowloris keep-alive 'X-a:' partial headers"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 3352 frames (1..60000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80' matches 120 frame(s), expected 60..∞ [claim: many half-open slowloris connections (>=60 SYNs)]
- PASS 'tcp matches "X-a:"' matches 960 frame(s), expected 50..∞ [claim: repeated slowloris keep-alive 'X-a:' partial headers]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode slowloris"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/slowloris.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/slowloris.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real tool timing/framing and a real nginx victim.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator.
- **Command:** `cyberlab run <lab> slowloris`
- **Environment:** `MODE=slowloris`, `PCAP=slowloris`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/slowloris.pcap tcp port 80` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/http_driver.sh slowloris 198.51.100.2` |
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

Generator output (last 15 lines of [`slowloris.generator.log`](slowloris.generator.log)):

```text
[05-12-2026 20:54:34] Sending keep-alive headers...
[05-12-2026 20:54:34] Socket count: 120
[05-12-2026 20:54:36] Sending keep-alive headers...
[05-12-2026 20:54:36] Socket count: 120
[05-12-2026 20:54:38] Sending keep-alive headers...
[05-12-2026 20:54:38] Socket count: 120
[05-12-2026 20:54:40] Sending keep-alive headers...
[05-12-2026 20:54:40] Socket count: 120
[05-12-2026 20:54:42] Sending keep-alive headers...
[05-12-2026 20:54:42] Socket count: 120
[05-12-2026 20:54:44] Sending keep-alive headers...
[05-12-2026 20:54:44] Socket count: 120
[05-12-2026 20:54:46] Sending keep-alive headers...
[05-12-2026 20:54:46] Socket count: 120
http_driver mode=slowloris done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> slowloris` with the copy as `<lab-dir>`. It regenerates `out/slowloris.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
