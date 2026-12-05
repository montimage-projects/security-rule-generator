# dirb.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:43Z; regenerate with: cyberlab doc <lab> dirb.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `g2suri-http-scan` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:03:00Z |
| Frames | 1930 (ether, pcap) |
| Duration | 0.088746 seconds (first packet 2026-12-05 21:02:56.198915 UTC) |
| Size | 967238 bytes |
| SHA-256 | `495072ebd6323eeccd02eccc14ce0ff5783196e0aa3ba195b21599c0de2704a7` |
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
  n0 -- "966 frames" --> n1
  n1 -- "964 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `36:9e:68:04:8d:a3` | `generator` (`g2suri/tools:1`) | 966 | 964 | Docker, while the lab ran |
| Server | `172.27.0.1` | `42:17:0f:e9:39:c8` | `victim` (`g2suri/tools:1`) | 964 | 966 | Docker, while the lab ran |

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

30 of 1930 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 47924 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /randomfile1 HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [8] 0.000 s HTTP GET /frand2 HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [10] 0.011 s HTTP GET /0 HTTP/1.1
  p1-->>p0: [11] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [12] 0.011 s HTTP GET /00 HTTP/1.1
  p1-->>p0: [13] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [14] 0.011 s HTTP GET /01 HTTP/1.1
  p1-->>p0: [15] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [16] 0.011 s HTTP GET /02 HTTP/1.1
  p1-->>p0: [17] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [18] 0.011 s HTTP GET /03 HTTP/1.1
  p1-->>p0: [19] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [20] 0.011 s HTTP GET /1 HTTP/1.1
  p1-->>p0: [21] 0.011 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [22] 0.012 s HTTP GET /10 HTTP/1.1
  p1-->>p0: [23] 0.012 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [24] 0.012 s HTTP GET /100 HTTP/1.1
  p1-->>p0: [25] 0.012 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [26] 0.012 s HTTP GET /1000 HTTP/1.1
  p1-->>p0: [27] 0.012 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [28] 0.012 s HTTP GET /123 HTTP/1.1
  p1-->>p0: [29] 0.012 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [30] 0.012 s HTTP GET /2 HTTP/1.1
  p1-->>p0: [31] 0.013 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [32] 0.013 s HTTP GET /20 HTTP/1.1
  p1-->>p0: [33] 0.013 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [34] 0.013 s HTTP GET /200 HTTP/1.1
  Note over p0,p1: 1900 more frame(s) not drawn, 7 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085"]
  y-axis "frames"
  bar [9, 0, 71, 217, 123, 170, 125, 119, 101, 118, 101, 117, 104, 98, 130, 138, 106, 83]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 1922
  "TCP" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1930 bytes:936334
  ip                                     frames:1930 bytes:936334
    tcp                                  frames:1930 bytes:936334
      http                               frames:1922 bytes:935790
        data-text-lines                  frames:961 bytes:761996
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1               964 762 kB        966 174 kB       1930 936 kB        0.000000000         0.0887
```

Packets (first 40 of 1930) (`tshark -n -r dirb.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 47924 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200884626 TSecr=0 WS=1024
    2   0.000015   172.27.0.1 → 172.27.0.2   TCP 74 80 → 47924 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273233638 TSecr=3200884626 WS=1024
    3   0.000024   172.27.0.2 → 172.27.0.1   TCP 66 47924 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200884626 TSecr=1273233638
    4   0.000061   172.27.0.2 → 172.27.0.1   HTTP 186 GET /randomfile1 HTTP/1.1 
    5   0.000064   172.27.0.1 → 172.27.0.2   TCP 66 80 → 47924 [ACK] Seq=1 Ack=121 Win=65536 Len=0 TSval=1273233638 TSecr=3200884626
    6   0.000342   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
    7   0.000386   172.27.0.2 → 172.27.0.1   TCP 66 47924 → 80 [ACK] Seq=121 Ack=729 Win=64512 Len=0 TSval=3200884626 TSecr=1273233638
    8   0.000477   172.27.0.2 → 172.27.0.1   HTTP 181 GET /frand2 HTTP/1.1 
    9   0.000550   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   10   0.010713   172.27.0.2 → 172.27.0.1   HTTP 176 GET /0 HTTP/1.1 
   11   0.010858   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   12   0.010925   172.27.0.2 → 172.27.0.1   HTTP 177 GET /00 HTTP/1.1 
   13   0.010974   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   14   0.011007   172.27.0.2 → 172.27.0.1   HTTP 177 GET /01 HTTP/1.1 
   15   0.011042   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   16   0.011069   172.27.0.2 → 172.27.0.1   HTTP 177 GET /02 HTTP/1.1 
   17   0.011097   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   18   0.011120   172.27.0.2 → 172.27.0.1   HTTP 177 GET /03 HTTP/1.1 
   19   0.011167   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   20   0.011272   172.27.0.2 → 172.27.0.1   HTTP 176 GET /1 HTTP/1.1 
   21   0.011460   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   22   0.011540   172.27.0.2 → 172.27.0.1   HTTP 177 GET /10 HTTP/1.1 
   23   0.011656   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   24   0.011725   172.27.0.2 → 172.27.0.1   HTTP 178 GET /100 HTTP/1.1 
   25   0.012184   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   26   0.012293   172.27.0.2 → 172.27.0.1   HTTP 179 GET /1000 HTTP/1.1 
   27   0.012353   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   28   0.012419   172.27.0.2 → 172.27.0.1   HTTP 178 GET /123 HTTP/1.1 
   29   0.012439   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   30   0.012467   172.27.0.2 → 172.27.0.1   HTTP 176 GET /2 HTTP/1.1 
   31   0.012506   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   32   0.012586   172.27.0.2 → 172.27.0.1   HTTP 177 GET /20 HTTP/1.1 
   33   0.012678   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   34   0.012731   172.27.0.2 → 172.27.0.1   HTTP 178 GET /200 HTTP/1.1 
   35   0.012770   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   36   0.012800   172.27.0.2 → 172.27.0.1   HTTP 179 GET /2000 HTTP/1.1 
   37   0.012840   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   38   0.012867   172.27.0.2 → 172.27.0.1   HTTP 179 GET /2001 HTTP/1.1 
   39   0.012902   172.27.0.1 → 172.27.0.2   HTTP 794 HTTP/1.1 404 Not Found  (text/html)
   40   0.012926   172.27.0.2 → 172.27.0.1   HTTP 179 GET /2002 HTTP/1.1
… 1890 more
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
  G->>V: dirb traffic
```

Real lab capture of mode dirb; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri == \"/randomfile1\"", "min": 1, "claim": "dirb calcula_nec() NEC probe 1"},
  {"filter": "http.request.uri == \"/frand2\"", "min": 1, "claim": "dirb calcula_nec() NEC probe 2"},
  {"filter": "http.user_agent == \"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)\"", "min": 900, "claim": "dirb AGENT_STRING on every word of small.txt"},
  {"filter": "http.response.code == 404", "window": 10, "min": 50, "claim": "a 404 burst"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1930 frames (1..300000)
- PASS 'http.request.uri == "/randomfile1"' matches 1 frame(s), expected 1..∞ [claim: dirb calcula_nec() NEC probe 1]
- PASS 'http.request.uri == "/frand2"' matches 1 frame(s), expected 1..∞ [claim: dirb calcula_nec() NEC probe 2]
- PASS 'http.user_agent == "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"' matches 961 frame(s), expected 900..∞ [claim: dirb AGENT_STRING on every word of small.txt]
- PASS 'http.response.code == 404' matches 958 frame(s), at most 958 in any 10 s window, expected 50..∞ in 10 s [claim: a 404 burst]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dirb"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dirb.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/dirb.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> dirb`
- **Environment:** `MODE=dirb`, `PCAP=dirb`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dirb.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh dirb` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh dirb` |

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

Generator output (last 15 lines of [`dirb.generator.log`](dirb.generator.log)):

```text
OPTION: Not Recursive
OPTION: Silent Mode

-----------------

GENERATED WORDS: 959

---- Scanning URL: http://victim/ ----
==> DIRECTORY: http://victim/admin/
==> DIRECTORY: http://victim/docs/
==> DIRECTORY: http://victim/images/

-----------------
END_TIME: Sat Dec  5 21:02:56 2026
DOWNLOADED: 959 - FOUND: 0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-http-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dirb` with the copy as `<lab-dir>`. It regenerates `out/dirb.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
