# slowhttptest.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:22Z; regenerate with: cyberlab doc <lab> slowhttptest.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | application-layer HTTP DoS lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `http_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:22Z |
| Frames | 3202 (ether, pcap) |
| Duration | 19.001499 seconds (first packet 2026-12-05 20:54:58.653233 UTC) |
| Size | 321966 bytes |
| SHA-256 | `b4399e38f528b3e7408e1d389fc9423fe2c90fb8b12180cc06950f64a2952d0b` |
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
  n0 -- "1728 frames" --> n1
  n1 -- "1474 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `0a:12:dc:fe:37:bd` | `generator` (`g1suri-dosgen:test`) | 1728 | 1474 | Docker, while the lab ran |
| Server | `198.51.100.2` | `d2:5f:b0:99:53:fe` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 1474 | 1728 | Docker, while the lab ran |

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

30 of 3202 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 35506 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 35518 → 80 [SYN]
  p0->>p1: [7] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [9] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [11] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.001 s TCP GET / HTTP/1.1
  p0->>p1: [15] 0.009 s TCP 35528 → 80 [SYN]
  p0->>p1: [19] 0.009 s TCP GET / HTTP/1.1
  p0->>p1: [23] 0.018 s TCP 35538 → 80 [SYN]
  p0->>p1: [26] 0.018 s TCP GET / HTTP/1.1
  p0->>p1: [28] 0.026 s TCP 35542 → 80 [SYN]
  p0->>p1: [31] 0.026 s TCP GET / HTTP/1.1
  p0->>p1: [33] 0.035 s TCP 35558 → 80 [SYN]
  p0->>p1: [36] 0.035 s TCP GET / HTTP/1.1
  p0->>p1: [38] 0.043 s TCP 35560 → 80 [SYN]
  p0->>p1: [41] 0.043 s TCP GET / HTTP/1.1
  p0->>p1: [43] 0.052 s TCP 35568 → 80 [SYN]
  p0->>p1: [46] 0.052 s TCP GET / HTTP/1.1
  p0->>p1: [48] 0.060 s TCP 35576 → 80 [SYN]
  p0->>p1: [51] 0.060 s TCP GET / HTTP/1.1
  p0->>p1: [53] 0.069 s TCP 35584 → 80 [SYN]
  p0->>p1: [56] 0.069 s TCP GET / HTTP/1.1
  p0->>p1: [58] 0.077 s TCP 35598 → 80 [SYN]
  p0->>p1: [61] 0.077 s TCP GET / HTTP/1.1
  p0->>p1: [63] 0.086 s TCP 35600 → 80 [SYN]
  p0->>p1: [66] 0.086 s TCP GET / HTTP/1.1
  p0->>p1: [68] 0.094 s TCP 35604 → 80 [SYN]
  p0->>p1: [71] 0.094 s TCP GET / HTTP/1.1
  p0->>p1: [73] 0.103 s TCP 35620 → 80 [SYN]
  p0->>p1: [76] 0.103 s TCP GET / HTTP/1.1
  Note over p0,p1: 3172 more frame(s) not drawn, 1853 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [602, 10, 240, 25, 227, 12, 240, 24, 221, 18, 229, 10, 242, 17, 228, 28, 217, 5, 258, 349]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3188
  "HTTP" : 14
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:3202 bytes:270710
  ip                                     frames:3202 bytes:270710
    tcp                                  frames:3202 bytes:270710
      http                               frames:14 bytes:6797
        data-text-lines                  frames:7 bytes:4767
          tcp.segments                   frames:7 bytes:4767
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2            1474 104 kB       1728 166 kB       3202 270 kB        0.000000000        19.0015
```

Packets (first 40 of 3202) (`tshark -n -r slowhttptest.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 35506 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634538 TSecr=0 WS=1024
    2   0.000031 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35506 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584800 TSecr=3844634538 WS=1024
    3   0.000051 198.51.100.3 → 198.51.100.2 TCP 66 35506 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634538 TSecr=3630584800
    4   0.000089 198.51.100.3 → 198.51.100.2 TCP 74 35518 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634538 TSecr=0 WS=1024
    5   0.000095 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35518 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584800 TSecr=3844634538 WS=1024
    6   0.000104 198.51.100.3 → 198.51.100.2 TCP 66 35518 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634538 TSecr=3630584800
    7   0.000549 198.51.100.3 → 198.51.100.2 HTTP 290 GET / HTTP/1.1 
    8   0.000568 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35506 [ACK] Seq=1 Ack=225 Win=65536 Len=0 TSval=3630584801 TSecr=3844634539
    9   0.000728 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   10   0.000746 198.51.100.3 → 198.51.100.2 TCP 66 35506 → 80 [ACK] Seq=225 Ack=239 Win=64512 Len=0 TSval=3844634539 TSecr=3630584801
   11   0.000766 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   12   0.000773 198.51.100.3 → 198.51.100.2 TCP 66 35506 → 80 [ACK] Seq=225 Ack=854 Win=64512 Len=0 TSval=3844634539 TSecr=3630584801
   13   0.000864 198.51.100.3 → 198.51.100.2 TCP 288 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   14   0.000878 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35518 [ACK] Seq=1 Ack=223 Win=65536 Len=0 TSval=3630584801 TSecr=3844634539
   15   0.009352 198.51.100.3 → 198.51.100.2 TCP 74 35528 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634548 TSecr=0 WS=1024
   16   0.009372 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35528 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584810 TSecr=3844634548 WS=1024
   17   0.009386 198.51.100.3 → 198.51.100.2 TCP 66 35528 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634548 TSecr=3630584810
   18   0.009424 198.51.100.3 → 198.51.100.2 TCP 66 35506 → 80 [FIN, ACK] Seq=225 Ack=854 Win=64512 Len=0 TSval=3844634548 TSecr=3630584801
   19   0.009443 198.51.100.3 → 198.51.100.2 TCP 288 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   20   0.009449 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35528 [ACK] Seq=1 Ack=223 Win=65536 Len=0 TSval=3630584810 TSecr=3844634548
   21   0.009457 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35506 [FIN, ACK] Seq=854 Ack=226 Win=65536 Len=0 TSval=3630584810 TSecr=3844634548
   22   0.009488 198.51.100.3 → 198.51.100.2 TCP 66 35506 → 80 [ACK] Seq=226 Ack=855 Win=64512 Len=0 TSval=3844634548 TSecr=3630584810
   23   0.017974 198.51.100.3 → 198.51.100.2 TCP 74 35538 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634556 TSecr=0 WS=1024
   24   0.017987 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35538 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584818 TSecr=3844634556 WS=1024
   25   0.017995 198.51.100.3 → 198.51.100.2 TCP 66 35538 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634556 TSecr=3630584818
   26   0.018009 198.51.100.3 → 198.51.100.2 TCP 288 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.018011 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35538 [ACK] Seq=1 Ack=223 Win=65536 Len=0 TSval=3630584818 TSecr=3844634556
   28   0.026426 198.51.100.3 → 198.51.100.2 TCP 74 35542 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634565 TSecr=0 WS=1024
   29   0.026436 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35542 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584827 TSecr=3844634565 WS=1024
   30   0.026443 198.51.100.3 → 198.51.100.2 TCP 66 35542 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634565 TSecr=3630584827
   31   0.026457 198.51.100.3 → 198.51.100.2 TCP 288 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   32   0.026459 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35542 [ACK] Seq=1 Ack=223 Win=65536 Len=0 TSval=3630584827 TSecr=3844634565
   33   0.034867 198.51.100.3 → 198.51.100.2 TCP 74 35558 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634573 TSecr=0 WS=1024
   34   0.034873 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35558 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584835 TSecr=3844634573 WS=1024
   35   0.034879 198.51.100.3 → 198.51.100.2 TCP 66 35558 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634573 TSecr=3630584835
   36   0.034890 198.51.100.3 → 198.51.100.2 TCP 288 GET / HTTP/1.1  [TCP segment of a reassembled PDU]
   37   0.034891 198.51.100.2 → 198.51.100.3 TCP 66 80 → 35558 [ACK] Seq=1 Ack=223 Win=65536 Len=0 TSval=3630584835 TSecr=3844634573
   38   0.043303 198.51.100.3 → 198.51.100.2 TCP 74 35560 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844634581 TSecr=0 WS=1024
   39   0.043308 198.51.100.2 → 198.51.100.3 TCP 74 80 → 35560 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630584844 TSecr=3844634581 WS=1024
   40   0.043313 198.51.100.3 → 198.51.100.2 TCP 66 35560 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844634582 TSecr=3630584844
… 3162 more
```

</details>

## Mechanism: Application-layer HTTP DoS lab

198.51.100.3 (generator) runs each tool against 198.51.100.2 (nginx). Capture in victim netns (tcp port 80).

slowloris holds many connections open with partial 'X-a:' headers; slowhttptest -H dribbles X- headers after a request carrying 'Referer: TESTING_PURPOSES_ONLY'; GoldenEye and HULK send high-rate GET/POST floods with no-cache Cache-Control and randomised query strings/user-agents.

### In this trace

_`mechanism.md` has no `## slowhttptest.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002, T1499.003 (attack.mitre.org), fetched this run.
- Tool sources: gkbrk/slowloris, shekyan/slowhttptest, jseidl/GoldenEye, grafov/hulk (pinned commits).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80", "min": 60, "claim": "many slowhttptest connections (>=60 SYNs)"},
  {"filter": "tcp matches \"TESTING_PURPOSES_ONLY\"", "min": 20, "claim": "slowhttptest default 'Referer: TESTING_PURPOSES_ONLY'"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 3202 frames (1..60000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80' matches 127 frame(s), expected 60..∞ [claim: many slowhttptest connections (>=60 SYNs)]
- PASS 'tcp matches "TESTING_PURPOSES_ONLY"' matches 127 frame(s), expected 20..∞ [claim: slowhttptest default 'Referer: TESTING_PURPOSES_ONLY']

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode slowhttptest"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/slowhttptest.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/slowhttptest.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real tool timing/framing and a real nginx victim.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator.
- **Command:** `cyberlab run <lab> slowhttptest`
- **Environment:** `MODE=slowhttptest`, `PCAP=slowhttptest`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/slowhttptest.pcap tcp port 80` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/http_driver.sh slowhttptest 198.51.100.2` |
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

Generator output (last 15 lines of [`slowhttptest.generator.log`](slowhttptest.generator.log)):

```text
[0;34musing proxy:[1;34m                      no proxy 

[0mSat Dec  5 20:55:13 2026:[1;32m
slow HTTP test status on [0;32m15[1;32mth second:

[1;32minitializing:[1;32m        0
[1;32mpending:     [1;32m        0
[1;32mconnected:   [1;32m        120
[1;32merror:       [1;32m        0
[1;32mclosed:      [1;32m        0
[1;32mservice available:[1;32m   [1;32mYES[0m
[0mSat Dec  5 20:55:17 2026:[0;36m
Test ended on 19th second
Exit status:[1;36m Hit test time limit
[0mhttp_driver mode=slowhttptest done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> slowhttptest` with the copy as `<lab-dir>`. It regenerates `out/slowhttptest.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
