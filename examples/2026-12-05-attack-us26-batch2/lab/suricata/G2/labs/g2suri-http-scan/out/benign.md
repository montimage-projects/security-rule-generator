# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:43Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `g2suri-http-scan` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:02:36Z |
| Frames | 200 (ether, pcap) |
| Duration | 3.106077 seconds (first packet 2026-12-05 21:02:29.550107 UTC) |
| Size | 28119 bytes |
| SHA-256 | `c62d7f7df6ef0def1e0552c0bed1b4ea5de01751d07ad314939c060ba3693617` |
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
  n0 -- "120 frames" --> n1
  n1 -- "80 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `56:3c:71:7e:98:62` | `generator` (`g2suri/tools:1`) | 120 | 80 | Docker, while the lab ran |
| Server | `172.27.0.1` | `06:20:9d:45:ae:c2` | `victim` (`g2suri/tools:1`) | 80 | 120 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Vulnerability Scanning |
| ATT&CK technique | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Wordlist Scanning (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → nmap-vuln.pcap: nmap -sV --script vuln -p 22,80; dirb.pcap: dirb small.txt; gobuster.pcap: gobuster dir small.txt

## What it contains

- **Protocol:** see docker-compose capture filter (tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (nmap-vuln.pcap, dirb.pcap, gobuster.pcap, benign.pcap)

### Exchange

30 of 200 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 40470 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.007 s TCP 40484 → 80 [SYN]
  p0->>p1: [14] 0.007 s HTTP GET /docs/ HTTP/1.1
  p1-->>p0: [16] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.012 s TCP 40492 → 80 [SYN]
  p0->>p1: [24] 0.012 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [26] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.018 s TCP 40494 → 80 [SYN]
  p0->>p1: [34] 0.018 s HTTP GET /robots.txt HTTP/1.1
  p1-->>p0: [36] 0.019 s HTTP HTTP/1.1 200 OK  (text/plain)
  p0->>p1: [41] 0.023 s TCP 40500 → 80 [SYN]
  p0->>p1: [44] 0.023 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [46] 0.023 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [51] 0.029 s TCP 40516 → 80 [SYN]
  p0->>p1: [54] 0.029 s HTTP GET /images/logo.png HTTP/1.1
  p1-->>p0: [56] 0.029 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [61] 1.035 s TCP 40524 → 80 [SYN]
  p0->>p1: [64] 1.035 s HTTP GET / HTTP/1.1
  p1-->>p0: [66] 1.035 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [71] 1.040 s TCP 40536 → 80 [SYN]
  p0->>p1: [74] 1.040 s HTTP GET /docs/ HTTP/1.1
  p1-->>p0: [76] 1.040 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [81] 1.044 s TCP 40544 → 80 [SYN]
  p0->>p1: [84] 1.044 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [86] 1.045 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [91] 1.049 s TCP 40558 → 80 [SYN]
  p0->>p1: [94] 1.049 s HTTP GET /robots.txt HTTP/1.1
  p1-->>p0: [96] 1.049 s HTTP HTTP/1.1 200 OK  (text/plain)
  Note over p0,p1: 170 more frame(s) not drawn, 140 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [60, 0, 0, 0, 0, 60, 0, 0, 0, 0, 60, 0, 0, 0, 0, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 160
  "HTTP" : 40
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:200 bytes:24895
  ip                                     frames:200 bytes:24895
    tcp                                  frames:200 bytes:24895
      http                               frames:40 bytes:14015
        data-text-lines                  frames:20 bytes:9424
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                80 13 kB         120 11 kB         200 24 kB         0.000000000         3.1061
```

Packets (first 40 of 200) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 40470 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200857977 TSecr=0 WS=1024
    2   0.000025   172.27.0.1 → 172.27.0.2   TCP 74 80 → 40470 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273206989 TSecr=3200857977 WS=1024
    3   0.000043   172.27.0.2 → 172.27.0.1   TCP 66 40470 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200857977 TSecr=1273206989
    4   0.000099   172.27.0.2 → 172.27.0.1   HTTP 232 GET / HTTP/1.1 
    5   0.000106   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40470 [ACK] Seq=1 Ack=167 Win=65536 Len=0 TSval=1273206989 TSecr=3200857977
    6   0.000380   172.27.0.1 → 172.27.0.2   HTTP 380 HTTP/1.1 200 OK  (text/html)
    7   0.000398   172.27.0.2 → 172.27.0.1   TCP 66 40470 → 80 [ACK] Seq=167 Ack=315 Win=64512 Len=0 TSval=3200857977 TSecr=1273206989
    8   0.000516   172.27.0.2 → 172.27.0.1   TCP 66 40470 → 80 [FIN, ACK] Seq=167 Ack=315 Win=64512 Len=0 TSval=3200857978 TSecr=1273206989
    9   0.000536   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40470 [FIN, ACK] Seq=315 Ack=168 Win=65536 Len=0 TSval=1273206990 TSecr=3200857978
   10   0.000549   172.27.0.2 → 172.27.0.1   TCP 66 40470 → 80 [ACK] Seq=168 Ack=316 Win=64512 Len=0 TSval=3200857978 TSecr=1273206990
   11   0.007253   172.27.0.2 → 172.27.0.1   TCP 74 40484 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200857984 TSecr=0 WS=1024
   12   0.007274   172.27.0.1 → 172.27.0.2   TCP 74 80 → 40484 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273206996 TSecr=3200857984 WS=1024
   13   0.007285   172.27.0.2 → 172.27.0.1   TCP 66 40484 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200857984 TSecr=1273206996
   14   0.007314   172.27.0.2 → 172.27.0.1   HTTP 237 GET /docs/ HTTP/1.1 
   15   0.007317   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40484 [ACK] Seq=1 Ack=172 Win=65536 Len=0 TSval=1273206996 TSecr=3200857984
   16   0.007493   172.27.0.1 → 172.27.0.2   HTTP 314 HTTP/1.1 200 OK  (text/html)
   17   0.007513   172.27.0.2 → 172.27.0.1   TCP 66 40484 → 80 [ACK] Seq=172 Ack=249 Win=64512 Len=0 TSval=3200857985 TSecr=1273206997
   18   0.007564   172.27.0.2 → 172.27.0.1   TCP 66 40484 → 80 [FIN, ACK] Seq=172 Ack=249 Win=64512 Len=0 TSval=3200857985 TSecr=1273206997
   19   0.007600   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40484 [FIN, ACK] Seq=249 Ack=173 Win=65536 Len=0 TSval=1273206997 TSecr=3200857985
   20   0.007632   172.27.0.2 → 172.27.0.1   TCP 66 40484 → 80 [ACK] Seq=173 Ack=250 Win=64512 Len=0 TSval=3200857985 TSecr=1273206997
   21   0.011736   172.27.0.2 → 172.27.0.1   TCP 74 40492 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200857989 TSecr=0 WS=1024
   22   0.011768   172.27.0.1 → 172.27.0.2   TCP 74 80 → 40492 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273207001 TSecr=3200857989 WS=1024
   23   0.011784   172.27.0.2 → 172.27.0.1   TCP 66 40492 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200857989 TSecr=1273207001
   24   0.011834   172.27.0.2 → 172.27.0.1   HTTP 238 GET /admin/ HTTP/1.1 
   25   0.011839   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40492 [ACK] Seq=1 Ack=173 Win=65536 Len=0 TSval=1273207001 TSecr=3200857989
   26   0.012032   172.27.0.1 → 172.27.0.2   HTTP 315 HTTP/1.1 200 OK  (text/html)
   27   0.012066   172.27.0.2 → 172.27.0.1   TCP 66 40492 → 80 [ACK] Seq=173 Ack=250 Win=64512 Len=0 TSval=3200857989 TSecr=1273207001
   28   0.012199   172.27.0.2 → 172.27.0.1   TCP 66 40492 → 80 [FIN, ACK] Seq=173 Ack=250 Win=64512 Len=0 TSval=3200857989 TSecr=1273207001
   29   0.012232   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40492 [FIN, ACK] Seq=250 Ack=174 Win=65536 Len=0 TSval=1273207001 TSecr=3200857989
   30   0.012269   172.27.0.2 → 172.27.0.1   TCP 66 40492 → 80 [ACK] Seq=174 Ack=251 Win=64512 Len=0 TSval=3200857989 TSecr=1273207001
   31   0.018406   172.27.0.2 → 172.27.0.1   TCP 74 40494 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200857995 TSecr=0 WS=1024
   32   0.018426   172.27.0.1 → 172.27.0.2   TCP 74 80 → 40494 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273207007 TSecr=3200857995 WS=1024
   33   0.018437   172.27.0.2 → 172.27.0.1   TCP 66 40494 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200857996 TSecr=1273207007
   34   0.018469   172.27.0.2 → 172.27.0.1   HTTP 242 GET /robots.txt HTTP/1.1 
   35   0.018473   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40494 [ACK] Seq=1 Ack=177 Win=65536 Len=0 TSval=1273207008 TSecr=3200857996
   36   0.018619   172.27.0.1 → 172.27.0.2   HTTP 313 HTTP/1.1 200 OK  (text/plain)
   37   0.018634   172.27.0.2 → 172.27.0.1   TCP 66 40494 → 80 [ACK] Seq=177 Ack=248 Win=64512 Len=0 TSval=3200857996 TSecr=1273207008
   38   0.018693   172.27.0.2 → 172.27.0.1   TCP 66 40494 → 80 [FIN, ACK] Seq=177 Ack=248 Win=64512 Len=0 TSval=3200857996 TSecr=1273207008
   39   0.018704   172.27.0.1 → 172.27.0.2   TCP 66 80 → 40494 [FIN, ACK] Seq=248 Ack=178 Win=65536 Len=0 TSval=1273207008 TSecr=3200857996
   40   0.018714   172.27.0.2 → 172.27.0.1   TCP 66 40494 → 80 [ACK] Seq=178 Ack=249 Win=64512 Len=0 TSval=3200857996 TSecr=1273207008
… 160 more
```

</details>

## Mechanism: nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: nmap-vuln.pcap, nmap -sV --script vuln -p 22,80, dirb.pcap, dirb small.txt, gobuster.pcap, gobuster dir small.txt
  V-->>G: server replies
```

Attack traces: nmap-vuln.pcap: nmap -sV --script vuln -p 22,80; dirb.pcap: dirb small.txt; gobuster.pcap: gobuster dir small.txt.
Benign traces: benign.pcap: a browser-like client fetching pages (21 requests, 6 404s).
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.response.code == 404", "min": 1, "max": 10, "claim": "a few missing files, no burst"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 200 frames (1..300000)
- PASS 'http.request' matches 20 frame(s), expected 15..∞
- PASS 'http' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.response.code == 404' matches 6 frame(s), expected 1..10 [claim: a few missing files, no burst]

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

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh benign` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh benign` |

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
| [`docker-compose.yml`](../docker-compose.yml) | `d06809a08e7e844c…` | same |
| [`gen.sh`](../gen.sh) | `69b6d69b6e6a0028…` | same |
| [`victim.sh`](../victim.sh) | `0bdc2a610b3b9cb5…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-http-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
