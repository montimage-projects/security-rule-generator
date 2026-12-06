# hulk.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:05:23Z; regenerate with: cyberlab doc <lab> hulk.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | application-layer HTTP DoS lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `http_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:05:17Z |
| Frames | 122172 (ether, pcap) |
| Duration | 4.955945 seconds (first packet 2026-12-05 21:05:06.814592 UTC) |
| Size | 22205802 bytes |
| SHA-256 | `47bb18ea253d500945d06fa8e285a152bc6e84529710a84704c89bbfc60977c7` |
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
  n0 -- "63401 frames" --> n1
  n1 -- "58771 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `42:30:41:68:04:c2` | `generator` (`g1suri-dosgen:test`) | 63401 | 58771 | Docker, while the lab ran |
| Server | `198.51.100.2` | `3a:66:15:5c:ae:86` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 58771 | 63401 | Docker, while the lab ran |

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

30 of 122172 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 43164 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 43166 → 80 [SYN]
  p0->>p1: [6] 0.000 s HTTP GET /?NYCJYJCHWA=NOW HTTP/1.1
  p0->>p1: [7] 0.000 s TCP 43178 → 80 [SYN]
  p1-->>p0: [12] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [14] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [17] 0.001 s HTTP GET /?NVWOEE=TYLZNAZPZ HTTP/1.1
  p0->>p1: [18] 0.001 s HTTP GET /?QXMEMKBWJN=QPXUXMQUH HTTP/1.1
  p1-->>p0: [21] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [23] 0.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [26] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [28] 0.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [33] 0.002 s TCP 43166 → 80 [RST, ACK]
  p0->>p1: [34] 0.002 s TCP 43182 → 80 [SYN]
  p0->>p1: [37] 0.002 s TCP 43192 → 80 [SYN]
  p0->>p1: [40] 0.003 s HTTP GET /?NYCJYJCHWA=NOW HTTP/1.1
  p1-->>p0: [42] 0.003 s TCP HTTP/1.1 200 OK
  p0->>p1: [44] 0.003 s TCP 43202 → 80 [SYN]
  p1-->>p0: [45] 0.003 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [50] 0.003 s HTTP GET /?NRIODL=PWJCIFPU HTTP/1.1
  p1-->>p0: [52] 0.003 s TCP HTTP/1.1 200 OK
  p1-->>p0: [54] 0.003 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [57] 0.003 s TCP 43178 → 80 [RST, ACK]
  p0->>p1: [58] 0.004 s TCP 43218 → 80 [SYN]
  p0->>p1: [61] 0.004 s TCP 43234 → 80 [SYN]
  p0->>p1: [63] 0.004 s HTTP GET /?QXMEMKBWJN=QPXUXMQUH HTTP/1.1
  p1-->>p0: [66] 0.004 s TCP HTTP/1.1 200 OK
  p1-->>p0: [68] 0.004 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [71] 0.004 s HTTP GET /?DMEO=YLBNQWDWJY HTTP/1.1
  p1-->>p0: [73] 0.004 s TCP HTTP/1.1 200 OK
  Note over p0,p1: 122142 more frame(s) not drawn, 80077 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [4934, 5132, 4270, 4656, 5171, 5053, 5031, 4980, 4821, 5098, 4974, 4749, 4948, 5093, 4344, 5197, 4889, 5055, 5036, 5088, 4749, 4963, 5247, 4805, 3889]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 102006
  "HTTP" : 20166
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:122172 bytes:20251026
  ip                                     frames:122172 bytes:20251026
    tcp                                  frames:122172 bytes:20251026
      http                               frames:20166 bytes:11007691
        data-text-lines                  frames:10083 bytes:6866523
          tcp.segments                   frames:10083 bytes:6866523
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2           58771 12 MB       63401 7740 kB    122172 20 MB         0.000000000         4.9559
```

Packets (first 40 of 122172) (`tshark -n -r hulk.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 43164 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845242699 TSecr=0 WS=1024
    2   0.000029 198.51.100.2 → 198.51.100.3 TCP 74 80 → 43164 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631192962 TSecr=3845242699 WS=1024
    3   0.000052 198.51.100.3 → 198.51.100.2 TCP 66 43164 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845242700 TSecr=3631192962
    4   0.000078 198.51.100.3 → 198.51.100.2 TCP 74 43166 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845242700 TSecr=0 WS=1024
    5   0.000097 198.51.100.2 → 198.51.100.3 TCP 74 80 → 43166 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631192962 TSecr=3845242700 WS=1024
    6   0.000105 198.51.100.3 → 198.51.100.2 HTTP 437 GET /?NYCJYJCHWA=NOW HTTP/1.1 
    7   0.000108 198.51.100.3 → 198.51.100.2 TCP 74 43178 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845242700 TSecr=0 WS=1024
    8   0.000109 198.51.100.3 → 198.51.100.2 TCP 66 43166 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845242700 TSecr=3631192962
    9   0.000112 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43164 [ACK] Seq=1 Ack=372 Win=65536 Len=0 TSval=3631192962 TSecr=3845242700
   10   0.000127 198.51.100.2 → 198.51.100.3 TCP 74 80 → 43178 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631192962 TSecr=3845242700 WS=1024
   11   0.000148 198.51.100.3 → 198.51.100.2 TCP 66 43178 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845242700 TSecr=3631192962
   12   0.000256 198.51.100.2 → 198.51.100.3 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   13   0.000279 198.51.100.3 → 198.51.100.2 TCP 66 43164 → 80 [ACK] Seq=372 Ack=234 Win=64512 Len=0 TSval=3845242700 TSecr=3631192962
   14   0.000299 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   15   0.000304 198.51.100.3 → 198.51.100.2 TCP 66 43164 → 80 [ACK] Seq=372 Ack=849 Win=64512 Len=0 TSval=3845242700 TSecr=3631192962
   16   0.000332 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43164 [FIN, ACK] Seq=849 Ack=372 Win=65536 Len=0 TSval=3631192962 TSecr=3845242700
   17   0.001350 198.51.100.3 → 198.51.100.2 HTTP 424 GET /?NVWOEE=TYLZNAZPZ HTTP/1.1 
   18   0.001357 198.51.100.3 → 198.51.100.2 HTTP 420 GET /?QXMEMKBWJN=QPXUXMQUH HTTP/1.1 
   19   0.001370 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43166 [ACK] Seq=1 Ack=355 Win=65536 Len=0 TSval=3631192963 TSecr=3845242701
   20   0.001371 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43178 [ACK] Seq=1 Ack=359 Win=65536 Len=0 TSval=3631192963 TSecr=3845242701
   21   0.001551 198.51.100.2 → 198.51.100.3 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   22   0.001580 198.51.100.3 → 198.51.100.2 TCP 66 43178 → 80 [ACK] Seq=359 Ack=234 Win=64512 Len=0 TSval=3845242701 TSecr=3631192963
   23   0.001620 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   24   0.001630 198.51.100.3 → 198.51.100.2 TCP 66 43178 → 80 [ACK] Seq=359 Ack=849 Win=64512 Len=0 TSval=3845242701 TSecr=3631192963
   25   0.001668 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43178 [FIN, ACK] Seq=849 Ack=359 Win=65536 Len=0 TSval=3631192963 TSecr=3845242701
   26   0.001722 198.51.100.2 → 198.51.100.3 TCP 299 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   27   0.001739 198.51.100.3 → 198.51.100.2 TCP 66 43166 → 80 [ACK] Seq=355 Ack=234 Win=64512 Len=0 TSval=3845242701 TSecr=3631192963
   28   0.001752 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   29   0.001758 198.51.100.3 → 198.51.100.2 TCP 66 43166 → 80 [ACK] Seq=355 Ack=849 Win=64512 Len=0 TSval=3845242701 TSecr=3631192963
   30   0.001774 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43166 [FIN, ACK] Seq=849 Ack=355 Win=65536 Len=0 TSval=3631192963 TSecr=3845242701
   31   0.001945 198.51.100.3 → 198.51.100.2 TCP 66 43164 → 80 [FIN, ACK] Seq=372 Ack=850 Win=64512 Len=0 TSval=3845242701 TSecr=3631192962
   32   0.001963 198.51.100.2 → 198.51.100.3 TCP 66 80 → 43164 [ACK] Seq=850 Ack=373 Win=65536 Len=0 TSval=3631192964 TSecr=3845242701
   33   0.002242 198.51.100.3 → 198.51.100.2 TCP 66 43166 → 80 [RST, ACK] Seq=355 Ack=850 Win=64512 Len=0 TSval=3845242702 TSecr=3631192963
   34   0.002441 198.51.100.3 → 198.51.100.2 TCP 74 43182 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845242702 TSecr=0 WS=1024
   35   0.002448 198.51.100.2 → 198.51.100.3 TCP 74 80 → 43182 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631192964 TSecr=3845242702 WS=1024
   36   0.002454 198.51.100.3 → 198.51.100.2 TCP 66 43182 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845242702 TSecr=3631192964
   37   0.002472 198.51.100.3 → 198.51.100.2 TCP 74 43192 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845242702 TSecr=0 WS=1024
   38   0.002494 198.51.100.2 → 198.51.100.3 TCP 74 80 → 43192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631192964 TSecr=3845242702 WS=1024
   39   0.002509 198.51.100.3 → 198.51.100.2 TCP 66 43192 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845242702 TSecr=3631192964
   40   0.002547 198.51.100.3 → 198.51.100.2 HTTP 437 GET /?NYCJYJCHWA=NOW HTTP/1.1
… 122132 more
```

</details>

## Mechanism: Application-layer HTTP DoS lab

198.51.100.3 (generator) runs each tool against 198.51.100.2 (nginx). Capture in victim netns (tcp port 80).

slowloris holds many connections open with partial 'X-a:' headers; slowhttptest -H dribbles X- headers after a request carrying 'Referer: TESTING_PURPOSES_ONLY'; GoldenEye and HULK send high-rate GET/POST floods with no-cache Cache-Control and randomised query strings/user-agents.

### In this trace

_`mechanism.md` has no `## hulk.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002, T1499.003 (attack.mitre.org), fetched this run.
- Tool sources: gkbrk/slowloris, shekyan/slowhttptest, jseidl/GoldenEye, grafov/hulk (pinned commits).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 100, "claim": "a HULK HTTP request flood (>=100 requests)"},
  {"filter": "http.cache_control contains \"no-cache\"", "min": 50, "claim": "HULK Cache-Control: no-cache on each request"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 122172 frames (1..800000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 10083 frame(s), expected 100..∞ [claim: a HULK HTTP request flood (>=100 requests)]
- PASS 'http.cache_control contains "no-cache"' matches 10083 frame(s), expected 50..∞ [claim: HULK Cache-Control: no-cache on each request]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode hulk"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/hulk.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/hulk.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real tool timing/framing and a real nginx victim.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator.
- **Command:** `cyberlab run <lab> hulk`
- **Environment:** `MODE=hulk`, `PCAP=hulk`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 262144 --immediate-mode -U -w /cap/hulk.pcap tcp port 80` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/http_driver.sh hulk 198.51.100.2` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `fefb0d2d00d4a943…` | same |
| [`http_driver.sh`](../http_driver.sh) | `1c6b7e982508ec8e…` | same |

Generator output (last 1 lines of [`hulk.generator.log`](hulk.generator.log)):

```text
http_driver mode=hulk done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> hulk` with the copy as `<lab-dir>`. It regenerates `out/hulk.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
