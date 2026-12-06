# benign-web.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:45:13Z; regenerate with: cyberlab doc <lab> benign-web.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | none: benign look-alike capture for T1205.001 rule 1092209 |
| Lab | `g2suri-web8000` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:45:12Z |
| Frames | 344 (ether, pcap) |
| Duration | 2.053601 seconds (first packet 2026-12-05 21:44:54.279583 UTC) |
| Size | 36432 bytes |
| SHA-256 | `d2d9c61ffc17deb8b264286cb6190d241ee6cd36599f83904a722beba8f8deb6` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n0 -- "192 frames" --> n1
  n1 -- "152 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `8e:94:97:ae:1d:03` | `generator` (`g2suri/tools:1`) | 192 | 152 | Docker, while the lab ran |
| Server | `172.27.0.1` | `ee:8f:5c:48:66:1f` | `victim` (`g2suri/tools:1`) | 152 | 192 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign look-alike capture for T1205.001 rule 1092209.

**Method followed:** tool source and documentation fetched in this run → none (look-alike only)

## What it contains

- **Protocol:** see docker-compose capture filter (tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (benign-web.pcap)

### Exchange

30 of 344 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 46312 → 8000 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.004 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.004 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [13] 0.010 s TCP 46320 → 8000 [SYN]
  p0->>p1: [16] 0.010 s HTTP GET /a2.js HTTP/1.1
  p1-->>p0: [18] 0.011 s TCP HTTP/1.0 200 OK
  p0->>p1: [20] 0.011 s TCP 46336 → 8000 [SYN]
  p1-->>p0: [21] 0.011 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p0->>p1: [29] 0.011 s HTTP GET /a5.js HTTP/1.1
  p1-->>p0: [31] 0.011 s TCP HTTP/1.0 200 OK
  p1-->>p0: [33] 0.011 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p0->>p1: [39] 0.012 s TCP 46366 → 8000 [SYN]
  p0->>p1: [40] 0.012 s TCP 46368 → 8000 [SYN]
  p0->>p1: [41] 0.012 s TCP 46350 → 8000 [SYN]
  p0->>p1: [47] 0.012 s HTTP GET /a3.js HTTP/1.1
  p0->>p1: [48] 0.012 s HTTP GET /a4.js HTTP/1.1
  p0->>p1: [52] 0.012 s HTTP GET /a1.js HTTP/1.1
  p1-->>p0: [54] 0.013 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 0.013 s TCP HTTP/1.0 200 OK
  p0->>p1: [58] 0.013 s TCP 46394 → 8000 [SYN]
  p0->>p1: [61] 0.013 s HTTP GET /a6.js HTTP/1.1
  p1-->>p0: [62] 0.013 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p1-->>p0: [65] 0.013 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p1-->>p0: [73] 0.013 s TCP HTTP/1.0 200 OK
  p1-->>p0: [75] 0.013 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p1-->>p0: [79] 0.013 s TCP HTTP/1.0 200 OK
  p1-->>p0: [82] 0.014 s HTTP HTTP/1.0 200 OK  (text/javascript)
  p0->>p1: [87] 0.018 s TCP 46878 → 9000 [SYN]
  p0->>p1: [90] 0.018 s HTTP GET / HTTP/1.1
  Note over p0,p1: 314 more frame(s) not drawn, 232 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [172, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 172]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 288
  "HTTP" : 56
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:344 bytes:30904
  ip                                     frames:344 bytes:30904
    tcp                                  frames:344 bytes:30904
      http                               frames:56 bytes:6148
        data-text-lines                  frames:28 bytes:2108
          tcp.segments                   frames:28 bytes:2108
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1               152 15 kB         192 15 kB         344 30 kB         0.000000000         2.0536
```

Packets (first 40 of 344) (`tshark -n -r benign-web.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 46312 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3203402706 TSecr=0 WS=1024
    2   0.000025   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 46312 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1275751719 TSecr=3203402706 WS=1024
    3   0.000043   172.27.0.2 → 172.27.0.1   TCP 66 46312 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3203402707 TSecr=1275751719
    4   0.000093   172.27.0.2 → 172.27.0.1   HTTP 140 GET / HTTP/1.1 
    5   0.000098   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46312 [ACK] Seq=1 Ack=75 Win=65536 Len=0 TSval=1275751719 TSecr=3203402707
    6   0.004379   172.27.0.1 → 172.27.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.004429   172.27.0.2 → 172.27.0.1   TCP 66 46312 → 8000 [ACK] Seq=75 Ack=186 Win=64512 Len=0 TSval=3203402711 TSecr=1275751723
    8   0.004470   172.27.0.1 → 172.27.0.2   HTTP 83 HTTP/1.0 200 OK  (text/html)
    9   0.004483   172.27.0.2 → 172.27.0.1   TCP 66 46312 → 8000 [ACK] Seq=75 Ack=203 Win=64512 Len=0 TSval=3203402711 TSecr=1275751723
   10   0.004519   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46312 [FIN, ACK] Seq=203 Ack=75 Win=65536 Len=0 TSval=1275751723 TSecr=3203402711
   11   0.004536   172.27.0.2 → 172.27.0.1   TCP 66 46312 → 8000 [FIN, ACK] Seq=75 Ack=204 Win=64512 Len=0 TSval=3203402711 TSecr=1275751723
   12   0.004545   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46312 [ACK] Seq=204 Ack=76 Win=65536 Len=0 TSval=1275751723 TSecr=3203402711
   13   0.010244   172.27.0.2 → 172.27.0.1   TCP 74 46320 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3203402717 TSecr=0 WS=1024
   14   0.010258   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 46320 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1275751729 TSecr=3203402717 WS=1024
   15   0.010268   172.27.0.2 → 172.27.0.1   TCP 66 46320 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   16   0.010292   172.27.0.2 → 172.27.0.1   HTTP 145 GET /a2.js HTTP/1.1 
   17   0.010294   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46320 [ACK] Seq=1 Ack=80 Win=65536 Len=0 TSval=1275751729 TSecr=3203402717
   18   0.010812   172.27.0.1 → 172.27.0.2   TCP 256 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   19   0.010829   172.27.0.2 → 172.27.0.1   TCP 66 46320 → 8000 [ACK] Seq=80 Ack=191 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   20   0.010839   172.27.0.2 → 172.27.0.1   TCP 74 46336 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3203402717 TSecr=0 WS=1024
   21   0.010851   172.27.0.1 → 172.27.0.2   HTTP 74 HTTP/1.0 200 OK  (text/javascript)
   22   0.010855   172.27.0.2 → 172.27.0.1   TCP 66 46320 → 8000 [ACK] Seq=80 Ack=199 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   23   0.010863   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 46336 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1275751729 TSecr=3203402717 WS=1024
   24   0.010870   172.27.0.2 → 172.27.0.1   TCP 66 46320 → 8000 [FIN, ACK] Seq=80 Ack=199 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   25   0.010873   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46320 [FIN, ACK] Seq=199 Ack=80 Win=65536 Len=0 TSval=1275751729 TSecr=3203402717
   26   0.010877   172.27.0.2 → 172.27.0.1   TCP 66 46320 → 8000 [ACK] Seq=81 Ack=200 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   27   0.010879   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46320 [ACK] Seq=200 Ack=81 Win=65536 Len=0 TSval=1275751729 TSecr=3203402717
   28   0.010880   172.27.0.2 → 172.27.0.1   TCP 66 46336 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3203402717 TSecr=1275751729
   29   0.010927   172.27.0.2 → 172.27.0.1   HTTP 145 GET /a5.js HTTP/1.1 
   30   0.010933   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46336 [ACK] Seq=1 Ack=80 Win=65536 Len=0 TSval=1275751729 TSecr=3203402717
   31   0.011351   172.27.0.1 → 172.27.0.2   TCP 256 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   32   0.011371   172.27.0.2 → 172.27.0.1   TCP 66 46336 → 8000 [ACK] Seq=80 Ack=191 Win=64512 Len=0 TSval=3203402718 TSecr=1275751730
   33   0.011393   172.27.0.1 → 172.27.0.2   HTTP 74 HTTP/1.0 200 OK  (text/javascript)
   34   0.011397   172.27.0.2 → 172.27.0.1   TCP 66 46336 → 8000 [ACK] Seq=80 Ack=199 Win=64512 Len=0 TSval=3203402718 TSecr=1275751730
   35   0.011412   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46336 [FIN, ACK] Seq=199 Ack=80 Win=65536 Len=0 TSval=1275751730 TSecr=3203402718
   36   0.011421   172.27.0.2 → 172.27.0.1   TCP 66 46336 → 8000 [FIN, ACK] Seq=80 Ack=199 Win=64512 Len=0 TSval=3203402718 TSecr=1275751730
   37   0.011427   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 46336 [ACK] Seq=200 Ack=81 Win=65536 Len=0 TSval=1275751730 TSecr=3203402718
   38   0.011435   172.27.0.2 → 172.27.0.1   TCP 66 46336 → 8000 [ACK] Seq=81 Ack=200 Win=64512 Len=0 TSval=3203402718 TSecr=1275751730
   39   0.011881   172.27.0.2 → 172.27.0.1   TCP 74 46366 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3203402718 TSecr=0 WS=1024
   40   0.011883   172.27.0.2 → 172.27.0.1   TCP 74 46368 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3203402718 TSecr=0 WS=1024
… 304 more
```

</details>

## Mechanism: normal HTTP clients to web services on ports 8000 and 9000 (parallel connections), a look-alike for the knock-port rule

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: none (look-alike only)
  V-->>G: server replies
```

Attack traces: none (look-alike only).
Benign traces: benign-web.pcap: 28 HTTP requests, 7 parallel connections per burst, to http.server on 8000 and 9000.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign-web traffic
```

Real lab capture of mode benign-web; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — none — benign look-alike capture for T1205.001 rule 1092209

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 8000", "window": 5, "min": 6, "claim": "parallel connections to an app on 8000"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 9000", "min": 6},
  {"filter": "http.response.code == 200", "min": 20},
  {"filter": "tcp.flags.reset == 1", "max": 0, "claim": "listening services: no RST"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 344 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 8000' matches 14 frame(s), at most 14 in any 5 s window, expected 6..∞ in 5 s [claim: parallel connections to an app on 8000]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 9000' matches 14 frame(s), expected 6..∞
- PASS 'http.response.code == 200' matches 28 frame(s), expected 20..∞
- PASS 'tcp.flags.reset == 1' matches 0 frame(s), expected 0..0 [claim: listening services: no RST]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-web"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-web.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign-web.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign-web`
- **Environment:** `MODE=benign-web`, `PCAP=benign-web`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-web.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh benign-web` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh benign-web` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:1` | `sha256:7965b7b966f0` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `fe0d9de91459b3d8…` | same |
| [`gen.sh`](../gen.sh) | `7fc33a580ef97873…` | same |
| [`victim.sh`](../victim.sh) | `3385ec32182a1da2…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-web8000`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-web` with the copy as `<lab-dir>`. It regenerates `out/benign-web.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
