# goldeneye.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:04:48Z; regenerate with: cyberlab doc <lab> goldeneye.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | application-layer HTTP DoS lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1499.003](https://attack.mitre.org/techniques/T1499/003/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html), [CAPEC-488](https://capec.mitre.org/data/definitions/488.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `http_floods` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:04:36Z |
| Frames | 321671 (ether, pcap) |
| Duration | 11.809940 seconds (first packet 2026-12-05 21:04:19.651239 UTC) |
| Size | 60905929 bytes |
| SHA-256 | `986a7d01edf3adce1d10e4e55959d201260e470031a1f28b7999f392a935d5c9` |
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
  n0 -- "187712 frames" --> n1
  n1 -- "133959 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `66:cb:e0:e0:21:ff` | `generator` (`g1suri-dosgen:test`) | 187712 | 133959 | Docker, while the lab ran |
| Server | `198.51.100.2` | `ae:09:1b:3d:89:7c` | `victim` (`nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 133959 | 187712 | Docker, while the lab ran |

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

30 of 321671 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 36130 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 36132 → 80 [SYN]
  p0->>p1: [7] 0.000 s HTTP GET /?cX2=sbKnolDm#amp;NR5jNnx=ltOAj5x#amp;iVuu=Tq04E1xpqnjL…
  p1-->>p0: [9] 0.000 s TCP HTTP/1.1 200 OK
  p0->>p1: [11] 0.000 s TCP 36158 → 80 [SYN]
  p1-->>p0: [14] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [16] 0.000 s HTTP GET /?2ooKPbVSOj=ISlcf1U#amp;pbxhHboH=45qMAxQnHPFIO#amp;qxn…
  p0->>p1: [18] 0.000 s HTTP GET /?pXmluhtC=8k8Cb#amp;ipIkUM=LJeRQq#amp;8hljHXjQW=n5r5fH…
  p0->>p1: [20] 0.001 s TCP 36170 → 80 [SYN]
  p0->>p1: [23] 0.001 s HTTP GET /?jaDuCBVwWh=RpRgg5cBjJ#amp;VJxGNQRFbk=KAS HTTP/1.1
  p1-->>p0: [25] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [29] 0.001 s TCP 36178 → 80 [SYN]
  p0->>p1: [32] 0.001 s TCP 36192 → 80 [SYN]
  p1-->>p0: [35] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [36] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [38] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [41] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [43] 0.001 s HTTP GET /?YgIBpftG=X0CDgtJNnWVquFXTN8jM#amp;QGsiSptm=SX3WOj…
  p1-->>p0: [45] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [47] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 0.001 s HTTP GET /?mUgp3t=EdMeXhYhpEesvFcDxMgX#amp;O0Lm8Cs=PDySpBSB#amp;…
  p1-->>p0: [51] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [53] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [55] 0.001 s TCP 36206 → 80 [SYN]
  p0->>p1: [58] 0.001 s HTTP GET /?TGHK6=emV6#amp;UmowmCcDh=lH4WPVcAGGUk HTTP/1.1
  p0->>p1: [60] 0.001 s TCP 36212 → 80 [SYN]
  p1-->>p0: [63] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [65] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [67] 0.001 s HTTP GET /?0ht56auu=Y2pa6tqH2mQVQaYr#amp;woVTuRputH=gMkK#amp;TcD…
  Note over p0,p1: 321641 more frame(s) not drawn, 213749 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11", "11.5"]
  y-axis "frames"
  bar [35613, 43753, 40008, 36239, 18999, 7428, 5612, 7580, 6947, 7158, 6624, 7085, 7573, 10874, 8614, 7899, 8085, 7466, 7624, 8694, 8850, 9258, 7950, 5738]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 267921
  "HTTP" : 53750
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:321671 bytes:55759169
  ip                                     frames:321671 bytes:55759169
    tcp                                  frames:321671 bytes:55759169
      http                               frames:53750 bytes:31250101
        data-text-lines                  frames:26875 bytes:18301875
          tcp.segments                   frames:26875 bytes:18301875
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2          133959 31 MB      187712 23 MB      321671 55 MB         0.000000000        11.8099
```

Packets (first 40 of 321671) (`tshark -n -r goldeneye.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 36130 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195536 TSecr=0 WS=1024
    2   0.000024 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36130 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145798 TSecr=3845195536 WS=1024
    3   0.000027 198.51.100.3 → 198.51.100.2 TCP 74 36132 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195536 TSecr=0 WS=1024
    4   0.000034 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36132 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145798 TSecr=3845195536 WS=1024
    5   0.000058 198.51.100.3 → 198.51.100.2 TCP 66 36132 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195536 TSecr=3631145798
    6   0.000085 198.51.100.3 → 198.51.100.2 TCP 66 36130 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195536 TSecr=3631145798
    7   0.000100 198.51.100.3 → 198.51.100.2 HTTP 477 GET /?cX2=sbKnolDm&NR5jNnx=ltOAj5x&iVuu=Tq04E1xpqnjLTcItbJvD&rkaSaM=UArVNI0P0vHYO1A&axM=E2NeFrUviJYXQH1A HTTP/1.1 
    8   0.000108 198.51.100.2 → 198.51.100.3 TCP 66 80 → 36132 [ACK] Seq=1 Ack=412 Win=65536 Len=0 TSval=3631145798 TSecr=3845195536
    9   0.000337 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   10   0.000354 198.51.100.3 → 198.51.100.2 TCP 66 36132 → 80 [ACK] Seq=412 Ack=239 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   11   0.000357 198.51.100.3 → 198.51.100.2 TCP 74 36158 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195537 TSecr=0 WS=1024
   12   0.000367 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36158 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145799 TSecr=3845195537 WS=1024
   13   0.000375 198.51.100.3 → 198.51.100.2 TCP 66 36158 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   14   0.000377 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   15   0.000385 198.51.100.3 → 198.51.100.2 TCP 66 36132 → 80 [ACK] Seq=412 Ack=854 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   16   0.000436 198.51.100.3 → 198.51.100.2 HTTP 579 GET /?2ooKPbVSOj=ISlcf1U&pbxhHboH=45qMAxQnHPFIO&qxneLOtX=Wrijb75FQrEK HTTP/1.1 
   17   0.000439 198.51.100.2 → 198.51.100.3 TCP 66 80 → 36158 [ACK] Seq=1 Ack=514 Win=65536 Len=0 TSval=3631145799 TSecr=3845195537
   18   0.000463 198.51.100.3 → 198.51.100.2 HTTP 421 GET /?pXmluhtC=8k8Cb&ipIkUM=LJeRQq&8hljHXjQW=n5r5fHk7Rmo26Fmy0Ao HTTP/1.1 
   19   0.000473 198.51.100.2 → 198.51.100.3 TCP 66 80 → 36130 [ACK] Seq=1 Ack=356 Win=65536 Len=0 TSval=3631145799 TSecr=3845195537
   20   0.000511 198.51.100.3 → 198.51.100.2 TCP 74 36170 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195537 TSecr=0 WS=1024
   21   0.000514 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36170 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145799 TSecr=3845195537 WS=1024
   22   0.000519 198.51.100.3 → 198.51.100.2 TCP 66 36170 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   23   0.000526 198.51.100.3 → 198.51.100.2 HTTP 478 GET /?jaDuCBVwWh=RpRgg5cBjJ&VJxGNQRFbk=KAS HTTP/1.1 
   24   0.000527 198.51.100.2 → 198.51.100.3 TCP 66 80 → 36170 [ACK] Seq=1 Ack=413 Win=65536 Len=0 TSval=3631145799 TSecr=3845195537
   25   0.000558 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   26   0.000579 198.51.100.3 → 198.51.100.2 TCP 66 36130 → 80 [ACK] Seq=356 Ack=239 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   27   0.000598 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   28   0.000605 198.51.100.3 → 198.51.100.2 TCP 66 36130 → 80 [ACK] Seq=356 Ack=854 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   29   0.000607 198.51.100.3 → 198.51.100.2 TCP 74 36178 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195537 TSecr=0 WS=1024
   30   0.000610 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36178 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145799 TSecr=3845195537 WS=1024
   31   0.000614 198.51.100.3 → 198.51.100.2 TCP 66 36178 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   32   0.000666 198.51.100.3 → 198.51.100.2 TCP 74 36192 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3845195537 TSecr=0 WS=1024
   33   0.000678 198.51.100.2 → 198.51.100.3 TCP 74 80 → 36192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3631145799 TSecr=3845195537 WS=1024
   34   0.000689 198.51.100.3 → 198.51.100.2 TCP 66 36192 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   35   0.000706 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   36   0.000712 198.51.100.2 → 198.51.100.3 TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   37   0.000717 198.51.100.3 → 198.51.100.2 TCP 66 36158 → 80 [ACK] Seq=514 Ack=239 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   38   0.000727 198.51.100.2 → 198.51.100.3 HTTP 681 HTTP/1.1 200 OK  (text/html)
   39   0.000730 198.51.100.3 → 198.51.100.2 TCP 66 36158 → 80 [ACK] Seq=514 Ack=854 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
   40   0.000731 198.51.100.3 → 198.51.100.2 TCP 66 36170 → 80 [ACK] Seq=413 Ack=239 Win=64512 Len=0 TSval=3845195537 TSecr=3631145799
… 321631 more
```

</details>

## Mechanism: Application-layer HTTP DoS lab

198.51.100.3 (generator) runs each tool against 198.51.100.2 (nginx). Capture in victim netns (tcp port 80).

slowloris holds many connections open with partial 'X-a:' headers; slowhttptest -H dribbles X- headers after a request carrying 'Referer: TESTING_PURPOSES_ONLY'; GoldenEye and HULK send high-rate GET/POST floods with no-cache Cache-Control and randomised query strings/user-agents.

### In this trace

_`mechanism.md` has no `## goldeneye.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002, T1499.003 (attack.mitre.org), fetched this run.
- Tool sources: gkbrk/slowloris, shekyan/slowhttptest, jseidl/GoldenEye, grafov/hulk (pinned commits).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 100, "claim": "a GoldenEye HTTP request flood (>=100 requests)"},
  {"filter": "http.cache_control contains \"no-cache\" || http.cache_control contains \"max-age=0\"", "min": 50, "claim": "GoldenEye no-cache / max-age=0 Cache-Control"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 321671 frames (1..800000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 26875 frame(s), expected 100..∞ [claim: a GoldenEye HTTP request flood (>=100 requests)]
- PASS 'http.cache_control contains "no-cache" || http.cache_control contains "max-age=0"' matches 26875 frame(s), expected 50..∞ [claim: GoldenEye no-cache / max-age=0 Cache-Control]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode goldeneye"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/goldeneye.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/goldeneye.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real tool timing/framing and a real nginx victim.
- **Server/client:** nginx:1.27-alpine victim (pinned @sha256); g1suri-dosgen generator image.
- **Stand-ins:** 198.51.100.2 victim, 198.51.100.3 generator.
- **Command:** `cyberlab run <lab> goldeneye`
- **Environment:** `MODE=goldeneye`, `PCAP=goldeneye`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 262144 --immediate-mode -U -w /cap/goldeneye.pcap tcp port 80` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/http_driver.sh goldeneye 198.51.100.2` |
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

Generator output (last 5 lines of [`goldeneye.generator.log`](goldeneye.generator.log)):

```text

GoldenEye v2.1 by Jan Seidl <jseidl@wroot.org>

Hitting webserver in mode 'get' with 2 workers running 8 connections each. Hit CTRL+C to cancel.
http_driver mode=goldeneye done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`http_floods`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> goldeneye` with the copy as `<lab-dir>`. It regenerates `out/goldeneye.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
