# nmap-vuln.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:43Z; regenerate with: cyberlab doc <lab> nmap-vuln.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | nmap -sV --script vuln, dirb and gobuster against an nginx web server vs normal browsing, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/), [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `g2suri-http-scan` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:04:22Z |
| Frames | 13284 (ether, pcap) |
| Duration | 67.559174 seconds (first packet 2026-12-05 21:03:08.193096 UTC) |
| Size | 2091597 bytes |
| SHA-256 | `0556815309ae6c0fbb6c5430afd01abf3b63b787bd2b567c599267e25224b2f7` |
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
  n0 -- "6806 frames" --> n1
  n1 -- "6478 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `66:89:f0:56:a5:36` | `generator` (`g2suri/tools:1`) | 6806 | 6478 | Docker, while the lab ran |
| Server | `172.27.0.1` | `1e:cd:75:7f:41:22` | `victim` (`g2suri/tools:1`) | 6478 | 6806 | Docker, while the lab ran |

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

30 of 13284 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 44436 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 44436 → 80 [RST]
  p0->>p1: [4] 0.000 s TCP 44436 → 22 [SYN]
  p1-->>p0: [5] 0.000 s TCP 22 → 44436 [RST, ACK]
  p0->>p1: [6] 0.059 s TCP 34432 → 80 [SYN]
  p0->>p1: [9] 6.065 s HTTP GET / HTTP/1.0
  p1-->>p0: [11] 6.065 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [14] 6.068 s TCP 37290 → 80 [SYN]
  p0->>p1: [17] 6.068 s TCP 37300 → 80 [SYN]
  p0->>p1: [20] 6.068 s TCP 37304 → 80 [SYN]
  p0->>p1: [23] 6.068 s TCP 37308 → 80 [SYN]
  p0->>p1: [26] 6.068 s TCP 37316 → 80 [SYN]
  p0->>p1: [29] 6.068 s TCP 37322 → 80 [SYN]
  p0->>p1: [32] 6.068 s TCP 37324 → 80 [SYN]
  p0->>p1: [35] 6.068 s TCP 37330 → 80 [SYN]
  p0->>p1: [38] 6.068 s TCP 37342 → 80 [SYN]
  p0->>p1: [41] 6.068 s TCP 37346 → 80 [SYN]
  p0->>p1: [44] 6.073 s TCP 37354 → 80 [SYN]
  p0->>p1: [47] 6.073 s TCP 37358 → 80 [SYN]
  p0->>p1: [50] 6.074 s TCP 37372 → 80 [SYN]
  p0->>p1: [53] 6.074 s TCP 37380 → 80 [SYN]
  p0->>p1: [56] 6.079 s TCP 37382 → 80 [SYN]
  p0->>p1: [59] 6.079 s TCP 37386 → 80 [SYN]
  p0->>p1: [62] 6.080 s TCP 37398 → 80 [SYN]
  p0->>p1: [65] 6.080 s TCP 37406 → 80 [SYN]
  p0->>p1: [68] 6.080 s TCP 37418 → 80 [SYN]
  p0->>p1: [71] 6.080 s TCP 37426 → 80 [SYN]
  p0->>p1: [74] 6.122 s TCP 37432 → 80 [SYN]
  p0->>p1: [77] 6.124 s HTTP GET / HTTP/1.0
  p1-->>p0: [79] 6.124 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 13254 more frame(s) not drawn, 9099 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65"]
  y-axis "frames"
  bar [8, 1902, 810, 361, 352, 275, 274, 326, 316, 363, 358, 363, 363, 7213]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 10544
  "HTTP" : 2736
  "HTTP/XML" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:13284 bytes:1879029
  ip                                     frames:13284 bytes:1879029
    tcp                                  frames:13284 bytes:1879029
      http                               frames:2740 bytes:1108889
        data-text-lines                  frames:1424 bytes:597594
          tcp.segments                   frames:260 bytes:106820
            http                         frames:256 bytes:105984
          http                           frames:38 bytes:55356
            data-text-lines              frames:37 bytes:53842
            tcp.segments                 frames:1 bytes:1514
        amf                              frames:12 bytes:12786
          _ws.malformed                  frames:12 bytes:12786
        xml                              frames:4 bytes:1808
        urlencoded-form                  frames:3 bytes:1635
          tcp.segments                   frames:1 bytes:286
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1              6478 1026 kB      6806 852 kB      13284 1879 kB       0.000000000        67.5592
```

Packets (first 40 of 13284) (`tshark -n -r nmap-vuln.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 58 44436 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000020   172.27.0.1 → 172.27.0.2   TCP 58 80 → 44436 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    3   0.000030   172.27.0.2 → 172.27.0.1   TCP 54 44436 → 80 [RST] Seq=1 Win=0 Len=0
    4   0.000038   172.27.0.2 → 172.27.0.1   TCP 58 44436 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    5   0.000042   172.27.0.1 → 172.27.0.2   TCP 54 22 → 44436 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    6   0.058756   172.27.0.2 → 172.27.0.1   TCP 74 34432 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200896679 TSecr=0 WS=1024
    7   0.058778   172.27.0.1 → 172.27.0.2   TCP 74 80 → 34432 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273245691 TSecr=3200896679 WS=1024
    8   0.058792   172.27.0.2 → 172.27.0.1   TCP 66 34432 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200896679 TSecr=1273245691
    9   6.064598   172.27.0.2 → 172.27.0.1   HTTP 84 GET / HTTP/1.0 
   10   6.064612   172.27.0.1 → 172.27.0.2   TCP 66 80 → 34432 [ACK] Seq=1 Ack=19 Win=65536 Len=0 TSval=1273251697 TSecr=3200902685
   11   6.065158   172.27.0.1 → 172.27.0.2   HTTP 375 HTTP/1.1 200 OK  (text/html)
   12   6.065899   172.27.0.2 → 172.27.0.1   TCP 66 34432 → 80 [FIN, ACK] Seq=19 Ack=311 Win=64512 Len=0 TSval=3200902686 TSecr=1273251697
   13   6.065916   172.27.0.1 → 172.27.0.2   TCP 66 80 → 34432 [ACK] Seq=311 Ack=20 Win=65536 Len=0 TSval=1273251698 TSecr=3200902686
   14   6.067618   172.27.0.2 → 172.27.0.1   TCP 74 37290 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   15   6.067632   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37290 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   16   6.067639   172.27.0.2 → 172.27.0.1   TCP 66 37290 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   17   6.067741   172.27.0.2 → 172.27.0.1   TCP 74 37300 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   18   6.067745   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37300 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   19   6.067750   172.27.0.2 → 172.27.0.1   TCP 66 37300 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   20   6.067822   172.27.0.2 → 172.27.0.1   TCP 74 37304 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   21   6.067827   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37304 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   22   6.067831   172.27.0.2 → 172.27.0.1   TCP 66 37304 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   23   6.067871   172.27.0.2 → 172.27.0.1   TCP 74 37308 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   24   6.067875   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37308 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   25   6.067880   172.27.0.2 → 172.27.0.1   TCP 66 37308 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   26   6.067912   172.27.0.2 → 172.27.0.1   TCP 74 37316 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   27   6.067916   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37316 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   28   6.067921   172.27.0.2 → 172.27.0.1   TCP 66 37316 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   29   6.067984   172.27.0.2 → 172.27.0.1   TCP 74 37322 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   30   6.067988   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37322 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   31   6.067992   172.27.0.2 → 172.27.0.1   TCP 66 37322 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   32   6.068093   172.27.0.2 → 172.27.0.1   TCP 74 37324 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   33   6.068097   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37324 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   34   6.068101   172.27.0.2 → 172.27.0.1   TCP 66 37324 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   35   6.068137   172.27.0.2 → 172.27.0.1   TCP 74 37330 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   36   6.068140   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37330 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   37   6.068144   172.27.0.2 → 172.27.0.1   TCP 66 37330 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
   38   6.068397   172.27.0.2 → 172.27.0.1   TCP 74 37342 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200902688 TSecr=0 WS=1024
   39   6.068402   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37342 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273251700 TSecr=3200902688 WS=1024
   40   6.068407   172.27.0.2 → 172.27.0.1   TCP 66 37342 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200902688 TSecr=1273251700
… 13244 more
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
  G->>V: nmap-vuln traffic
```

Real lab capture of mode nmap-vuln; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1595.002 Vulnerability Scanning; T1595.003 Wordlist Scanning (attack.mitre.org)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Nmap Scripting Engine\"", "min": 20, "claim": "NSE scripts send the default NSE User-Agent"},
  {"filter": "http.response.code == 404", "min": 20}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 13284 frames (1..300000)
- PASS 'http.user_agent contains "Nmap Scripting Engine"' matches 1170 frame(s), expected 20..∞ [claim: NSE scripts send the default NSE User-Agent]
- PASS 'http.response.code == 404' matches 1484 frame(s), expected 20..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode nmap-vuln"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/nmap-vuln.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/nmap-vuln.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> nmap-vuln`
- **Environment:** `MODE=nmap-vuln`, `PCAP=nmap-vuln`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/nmap-vuln.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh nmap-vuln` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh nmap-vuln` |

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

Generator output (last 15 lines of [`nmap-vuln.generator.log`](nmap-vuln.generator.log)):

```text
|       https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-3192
|_      https://www.securityfocus.com/bid/49303
|_http-server-header: nginx/1.24.0 (Ubuntu)
|_http-csrf: Couldn't find any CSRF vulnerabilities.
|_http-stored-xss: Couldn't find any stored XSS vulnerabilities.
| http-enum: 
|   /admin/: Possible admin folder
|   /admin/index.html: Possible admin folder
|   /robots.txt: Robots file
|_  /docs/: Potentially interesting folder
MAC Address: 1E:CD:75:7F:41:22 (Unknown)
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 67.72 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-http-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> nmap-vuln` with the copy as `<lab-dir>`. It regenerates `out/nmap-vuln.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
