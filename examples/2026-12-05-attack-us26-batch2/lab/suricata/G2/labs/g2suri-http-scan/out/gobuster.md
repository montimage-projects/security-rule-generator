# gobuster.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:43Z; regenerate with: cyberlab doc <lab> gobuster.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `g2suri-http-scan` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:02:48Z |
| Frames | 2024 (ether, pcap) |
| Duration | 0.044163 seconds (first packet 2026-12-05 21:02:43.797976 UTC) |
| Size | 566024 bytes |
| SHA-256 | `c5e30edbca8c0d5b68b0e663bf9dfdd8623284179521955d48494e0a684a9cea` |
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
  n0 -- "1025 frames" --> n1
  n1 -- "999 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `42:73:52:c0:88:73` | `generator` (`g2suri/tools:1`) | 1025 | 999 | Docker, while the lab ran |
| Server | `172.27.0.1` | `ca:bf:5e:ea:0b:43` | `victim` (`g2suri/tools:1`) | 999 | 1025 | Docker, while the lab ran |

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

30 of 2024 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 50924 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.001 s HTTP GET /5e3b5501-3830-4312-be7e-91f4f4d603d8 HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [10] 0.001 s HTTP GET /10 HTTP/1.1
  p1-->>p0: [11] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [12] 0.002 s HTTP GET /00 HTTP/1.1
  p0->>p1: [13] 0.002 s TCP 50936 → 80 [SYN]
  p0->>p1: [14] 0.002 s TCP 50944 → 80 [SYN]
  p0->>p1: [18] 0.002 s TCP 50952 → 80 [SYN]
  p1-->>p0: [20] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [22] 0.002 s TCP 50960 → 80 [SYN]
  p0->>p1: [23] 0.002 s TCP 50982 → 80 [SYN]
  p0->>p1: [27] 0.002 s TCP 50966 → 80 [SYN]
  p0->>p1: [32] 0.002 s HTTP GET /123 HTTP/1.1
  p0->>p1: [34] 0.002 s TCP 50994 → 80 [SYN]
  p0->>p1: [35] 0.002 s TCP 51006 → 80 [SYN]
  p0->>p1: [36] 0.002 s TCP 51020 → 80 [SYN]
  p0->>p1: [43] 0.002 s HTTP GET /1 HTTP/1.1
  p0->>p1: [45] 0.002 s TCP 51030 → 80 [SYN]
  p0->>p1: [48] 0.002 s HTTP GET /2 HTTP/1.1
  p0->>p1: [49] 0.002 s HTTP GET /100 HTTP/1.1
  p0->>p1: [51] 0.002 s HTTP GET /01 HTTP/1.1
  p1-->>p0: [54] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [55] 0.002 s HTTP GET /03 HTTP/1.1
  p0->>p1: [58] 0.002 s HTTP GET /1000 HTTP/1.1
  p1-->>p0: [61] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p1-->>p0: [62] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [64] 0.002 s HTTP GET /02 HTTP/1.1
  Note over p0,p1: 1994 more frame(s) not drawn, 89 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042", "0.044"]
  y-axis "frames"
  bar [59, 99, 107, 117, 109, 79, 104, 106, 80, 96, 80, 92, 104, 73, 113, 80, 84, 105, 89, 70, 58, 90, 30]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 1922
  "TCP" : 102
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2024 bytes:533616
  ip                                     frames:2024 bytes:533616
    tcp                                  frames:2024 bytes:533616
      http                               frames:1922 bytes:526676
        data-text-lines                  frames:961 bytes:379771
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1               999 382 kB       1025 151 kB       2024 533 kB        0.000000000         0.0442
```

Packets (first 40 of 2024) (`tshark -n -r gobuster.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 50924 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872225 TSecr=0 WS=1024
    2   0.000019   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50924 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221237 TSecr=3200872225 WS=1024
    3   0.000033   172.27.0.2 → 172.27.0.1   TCP 66 50924 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872225 TSecr=1273221237
    4   0.000167   172.27.0.2 → 172.27.0.1   HTTP 147 GET / HTTP/1.1 
    5   0.000182   172.27.0.1 → 172.27.0.2   TCP 66 80 → 50924 [ACK] Seq=1 Ack=82 Win=65536 Len=0 TSval=1273221237 TSecr=3200872225
    6   0.000406   172.27.0.1 → 172.27.0.2   HTTP 412 HTTP/1.1 200 OK  (text/html)
    7   0.000418   172.27.0.2 → 172.27.0.1   TCP 66 50924 → 80 [ACK] Seq=82 Ack=347 Win=64512 Len=0 TSval=3200872225 TSecr=1273221237
    8   0.000669   172.27.0.2 → 172.27.0.1   HTTP 183 GET /5e3b5501-3830-4312-be7e-91f4f4d603d8 HTTP/1.1 
    9   0.000775   172.27.0.1 → 172.27.0.2   HTTP 395 HTTP/1.1 404 Not Found  (text/html)
   10   0.001321   172.27.0.2 → 172.27.0.1   HTTP 149 GET /10 HTTP/1.1 
   11   0.001351   172.27.0.1 → 172.27.0.2   HTTP 395 HTTP/1.1 404 Not Found  (text/html)
   12   0.001580   172.27.0.2 → 172.27.0.1   HTTP 149 GET /00 HTTP/1.1 
   13   0.001684   172.27.0.2 → 172.27.0.1   TCP 74 50936 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   14   0.001689   172.27.0.2 → 172.27.0.1   TCP 74 50944 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   15   0.001695   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50936 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   16   0.001702   172.27.0.2 → 172.27.0.1   TCP 66 50936 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   17   0.001702   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50944 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   18   0.001704   172.27.0.2 → 172.27.0.1   TCP 74 50952 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   19   0.001712   172.27.0.2 → 172.27.0.1   TCP 66 50944 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   20   0.001718   172.27.0.1 → 172.27.0.2   HTTP 395 HTTP/1.1 404 Not Found  (text/html)
   21   0.001721   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50952 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   22   0.001728   172.27.0.2 → 172.27.0.1   TCP 74 50960 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   23   0.001729   172.27.0.2 → 172.27.0.1   TCP 74 50982 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   24   0.001733   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50982 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   25   0.001735   172.27.0.2 → 172.27.0.1   TCP 66 50952 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   26   0.001737   172.27.0.2 → 172.27.0.1   TCP 66 50982 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   27   0.001742   172.27.0.2 → 172.27.0.1   TCP 74 50966 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   28   0.001743   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50960 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   29   0.001755   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50966 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   30   0.001757   172.27.0.2 → 172.27.0.1   TCP 66 50960 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   31   0.001768   172.27.0.2 → 172.27.0.1   TCP 66 50966 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
   32   0.001793   172.27.0.2 → 172.27.0.1   HTTP 150 GET /123 HTTP/1.1 
   33   0.001800   172.27.0.1 → 172.27.0.2   TCP 66 80 → 50944 [ACK] Seq=1 Ack=85 Win=65536 Len=0 TSval=1273221239 TSecr=3200872227
   34   0.001807   172.27.0.2 → 172.27.0.1   TCP 74 50994 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   35   0.001814   172.27.0.2 → 172.27.0.1   TCP 74 51006 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   36   0.001817   172.27.0.2 → 172.27.0.1   TCP 74 51020 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200872227 TSecr=0 WS=1024
   37   0.001825   172.27.0.1 → 172.27.0.2   TCP 74 80 → 51006 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   38   0.001826   172.27.0.1 → 172.27.0.2   TCP 74 80 → 51020 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   39   0.001830   172.27.0.1 → 172.27.0.2   TCP 74 80 → 50994 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273221239 TSecr=3200872227 WS=1024
   40   0.001835   172.27.0.2 → 172.27.0.1   TCP 66 51020 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200872227 TSecr=1273221239
… 1984 more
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
  G->>V: gobuster traffic
```

Real lab capture of mode gobuster; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"gobuster/\"", "min": 900, "claim": "gobuster DefaultUserAgent gobuster/<version>"},
  {"filter": "http.response.code == 404", "window": 10, "min": 50, "claim": "a 404 burst"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2024 frames (1..300000)
- PASS 'http.user_agent contains "gobuster/"' matches 961 frame(s), expected 900..∞ [claim: gobuster DefaultUserAgent gobuster/<version>]
- PASS 'http.response.code == 404' matches 957 frame(s), at most 957 in any 10 s window, expected 50..∞ in 10 s [claim: a 404 burst]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode gobuster"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/gobuster.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/gobuster.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> gobuster`
- **Environment:** `MODE=gobuster`, `PCAP=gobuster`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/gobuster.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh gobuster` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh gobuster` |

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

Generator output (last 6 lines of [`gobuster.generator.log`](gobuster.generator.log)):

```text

[2K/admin                (Status: 301) [Size: 178] [--> http://victim/admin/]

[2K/docs                 (Status: 301) [Size: 178] [--> http://victim/docs/]

[2K/images               (Status: 301) [Size: 178] [--> http://victim/images/]
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-http-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> gobuster` with the copy as `<lab-dir>`. It regenerates `out/gobuster.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
