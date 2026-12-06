# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:44:41Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap -sV --script vuln: NSE HTTP requests with "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" and /nmaplowercheck probes; rules 1091221 (NSE User-Agent) and 1091222 (nmaplowercheck URI); fire.

| | |
|---|---|
| Mission | nmap vulnerability scan (-sV --script vuln) of an nginx web server (attack) vs browser-like page views (benign), for Snort 3 rules |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Lab | `1091221.sg2_nmap_vuln` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:44:39Z |
| Frames | 13354 (ether, pcap) |
| Duration | 67.164194 seconds (first packet 2026-12-05 20:43:27.644332 UTC) |
| Size | 2054129 bytes |
| SHA-256 | `ae29cf53eb2e7664960346201b1e83b0e9f5f8cf92c2af587bdcf58d2a24c0ea` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.29.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) attacks **Victim `172.29.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.29.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Victim<br/>172.29.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "6842 frames" --> n1
  n1 -- "6512 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.2` | `1e:88:ed:89:6b:be` | `generator` (`snortg2/kali-tools:20261205`) | 6842 | 6512 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `42:11:7c:c5:5f:63` | `victim` (`snortg2/kali-tools:20261205`) | 6512 | 6842 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning (attack.mitre.org/techniques/T1595/002/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1595.002 + nmap book "NSE script categories: vuln" → nmap 7.99 -sV --script vuln -p 80

## What it contains

- **Protocol:** HTTP over TCP 80
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** nmap NSE vulnerability scanning (T1595.002) against HTTP; nginx
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 13354 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 55954 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 55954 → 80 [RST]
  p0->>p1: [4] 0.081 s TCP 33167 → 80 [SYN]
  p0->>p1: [7] 6.086 s HTTP GET / HTTP/1.0
  p1-->>p0: [9] 6.087 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [12] 6.089 s TCP 33808 → 80 [SYN]
  p0->>p1: [15] 6.089 s TCP 33820 → 80 [SYN]
  p0->>p1: [18] 6.089 s TCP 33822 → 80 [SYN]
  p0->>p1: [21] 6.089 s TCP 33830 → 80 [SYN]
  p0->>p1: [24] 6.089 s TCP 33842 → 80 [SYN]
  p0->>p1: [27] 6.089 s TCP 33858 → 80 [SYN]
  p0->>p1: [30] 6.089 s TCP 33860 → 80 [SYN]
  p0->>p1: [33] 6.089 s TCP 33876 → 80 [SYN]
  p0->>p1: [36] 6.089 s TCP 33890 → 80 [SYN]
  p0->>p1: [39] 6.090 s TCP 33892 → 80 [SYN]
  p0->>p1: [42] 6.107 s TCP 33906 → 80 [SYN]
  p0->>p1: [45] 6.109 s TCP 33910 → 80 [SYN]
  p0->>p1: [48] 6.109 s TCP 33926 → 80 [SYN]
  p0->>p1: [51] 6.110 s TCP 33928 → 80 [SYN]
  p0->>p1: [54] 6.110 s TCP 33944 → 80 [SYN]
  p0->>p1: [57] 6.110 s TCP 33954 → 80 [SYN]
  p0->>p1: [60] 6.110 s TCP 33960 → 80 [SYN]
  p0->>p1: [63] 6.110 s TCP 33962 → 80 [SYN]
  p0->>p1: [66] 6.110 s TCP 33974 → 80 [SYN]
  p0->>p1: [69] 6.110 s TCP 33990 → 80 [SYN]
  p0->>p1: [72] 6.110 s TCP 34006 → 80 [SYN]
  p0->>p1: [75] 6.113 s HTTP POST /sdk HTTP/1.1
  p1-->>p0: [77] 6.113 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [79] 6.113 s HTTP GET / HTTP/1.1
  p0->>p1: [82] 6.113 s HTTP GET /nmaplowercheck1796503413 HTTP/1.1
  Note over p0,p1: 13324 more frame(s) not drawn, 9151 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65"]
  y-axis "frames"
  bar [6, 1939, 817, 363, 352, 275, 278, 326, 322, 364, 368, 369, 363, 7212]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 10622
  "HTTP" : 2728
  "HTTP/XML" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:13354 bytes:1840441
  ip                                     frames:13354 bytes:1840441
    tcp                                  frames:13354 bytes:1840441
      http                               frames:2732 bytes:1072265
        data-text-lines                  frames:1403 bytes:548120
          tcp.segments                   frames:260 bytes:125243
            http                         frames:254 bytes:124405
          http                           frames:15 bytes:19681
            data-text-lines              frames:14 bytes:19176
        amf                              frames:12 bytes:12834
          _ws.malformed                  frames:12 bytes:12834
        urlencoded-form                  frames:3 bytes:1647
        xml                              frames:4 bytes:1824
            tcp.segments                 frames:1 bytes:446
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1              6512 974 kB       6842 866 kB      13354 1840 kB       0.000000000        67.1642
```

Packets (first 40 of 13354) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 58 55954 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000018   172.29.0.1 → 172.29.0.2   TCP 58 80 → 55954 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    3   0.000028   172.29.0.2 → 172.29.0.1   TCP 54 55954 → 80 [RST] Seq=1 Win=0 Len=0
    4   0.081188   172.29.0.2 → 172.29.0.1   TCP 74 33167 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320971232 TSecr=0 WS=1024
    5   0.081211   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33167 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683765550 TSecr=2320971232 WS=1024
    6   0.081221   172.29.0.2 → 172.29.0.1   TCP 66 33167 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320971233 TSecr=683765550
    7   6.086073   172.29.0.2 → 172.29.0.1   HTTP 84 GET / HTTP/1.0 
    8   6.086088   172.29.0.1 → 172.29.0.2   TCP 66 80 → 33167 [ACK] Seq=1 Ack=19 Win=65536 Len=0 TSval=683771554 TSecr=2320977237
    9   6.086717   172.29.0.1 → 172.29.0.2   HTTP 440 HTTP/1.1 200 OK  (text/html)
   10   6.087283   172.29.0.2 → 172.29.0.1   TCP 66 33167 → 80 [FIN, ACK] Seq=19 Ack=376 Win=64512 Len=0 TSval=2320977239 TSecr=683771555
   11   6.087297   172.29.0.1 → 172.29.0.2   TCP 66 80 → 33167 [ACK] Seq=376 Ack=20 Win=65536 Len=0 TSval=683771556 TSecr=2320977239
   12   6.088589   172.29.0.2 → 172.29.0.1   TCP 74 33808 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977240 TSecr=0 WS=1024
   13   6.088603   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33808 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771557 TSecr=2320977240 WS=1024
   14   6.088610   172.29.0.2 → 172.29.0.1   TCP 66 33808 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977240 TSecr=683771557
   15   6.088804   172.29.0.2 → 172.29.0.1   TCP 74 33820 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977240 TSecr=0 WS=1024
   16   6.088810   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33820 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771557 TSecr=2320977240 WS=1024
   17   6.088815   172.29.0.2 → 172.29.0.1   TCP 66 33820 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977240 TSecr=683771557
   18   6.088883   172.29.0.2 → 172.29.0.1   TCP 74 33822 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977240 TSecr=0 WS=1024
   19   6.088888   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33822 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771557 TSecr=2320977240 WS=1024
   20   6.088892   172.29.0.2 → 172.29.0.1   TCP 66 33822 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977240 TSecr=683771557
   21   6.088927   172.29.0.2 → 172.29.0.1   TCP 74 33830 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977240 TSecr=0 WS=1024
   22   6.088932   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33830 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771557 TSecr=2320977240 WS=1024
   23   6.088939   172.29.0.2 → 172.29.0.1   TCP 66 33830 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977240 TSecr=683771557
   24   6.088995   172.29.0.2 → 172.29.0.1   TCP 74 33842 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977240 TSecr=0 WS=1024
   25   6.088999   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33842 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771557 TSecr=2320977240 WS=1024
   26   6.089004   172.29.0.2 → 172.29.0.1   TCP 66 33842 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977240 TSecr=683771557
   27   6.089281   172.29.0.2 → 172.29.0.1   TCP 74 33858 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977241 TSecr=0 WS=1024
   28   6.089284   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33858 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771558 TSecr=2320977241 WS=1024
   29   6.089289   172.29.0.2 → 172.29.0.1   TCP 66 33858 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977241 TSecr=683771558
   30   6.089350   172.29.0.2 → 172.29.0.1   TCP 74 33860 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977241 TSecr=0 WS=1024
   31   6.089354   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33860 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771558 TSecr=2320977241 WS=1024
   32   6.089357   172.29.0.2 → 172.29.0.1   TCP 66 33860 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977241 TSecr=683771558
   33   6.089433   172.29.0.2 → 172.29.0.1   TCP 74 33876 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977241 TSecr=0 WS=1024
   34   6.089437   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33876 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771558 TSecr=2320977241 WS=1024
   35   6.089441   172.29.0.2 → 172.29.0.1   TCP 66 33876 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977241 TSecr=683771558
   36   6.089496   172.29.0.2 → 172.29.0.1   TCP 74 33890 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977241 TSecr=0 WS=1024
   37   6.089500   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33890 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771558 TSecr=2320977241 WS=1024
   38   6.089504   172.29.0.2 → 172.29.0.1   TCP 66 33890 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2320977241 TSecr=683771558
   39   6.089550   172.29.0.2 → 172.29.0.1   TCP 74 33892 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2320977241 TSecr=0 WS=1024
   40   6.089554   172.29.0.1 → 172.29.0.2   TCP 74 80 → 33892 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683771558 TSecr=2320977241 WS=1024
… 13314 more
```

</details>

## Mechanism: nmap NSE vulnerability scan (T1595.002)

**Who is who:** `generator` = scanner (nmap 7.99, Kali package), `victim` = web server (nginx 1.30 on TCP 80). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant N as nmap (NSE)
  participant W as nginx :80
  N->>W: -sV service probes (GET / HTTP/1.0, OPTIONS, ...)
  N->>W: NSE vuln scripts: HTTP requests, User-Agent "Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)"
  N->>W: GET /nmaplowercheck<epoch> (404 fingerprinting, http-* scripts)
  W-->>N: 200/301/404 responses
```

NSE's http library sends a fixed default User-Agent unless the user overrides `http.useragent`; several http-* scripts first request `/nmaplowercheck<time>` to learn the server's 404 behaviour.

### In this trace

```mermaid
sequenceDiagram
  participant N as nmap -sV --script vuln
  participant W as nginx
  N->>W: hundreds of NSE HTTP requests
  W-->>N: mostly 404
```

### References

- [MITRE ATT&CK T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- [Nmap NSE usage and categories](https://nmap.org/book/nse-usage.html)
- [ET Open 2009358 ET SCAN Nmap Scripting Engine User-Agent Detected](https://rules.emergingthreats.net/open/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Nmap Scripting Engine\"", "min": 10, "claim": "NSE HTTP requests carry the NSE default User-Agent (nselib/http.lua)"},
  {"filter": "http.request", "min": 50, "claim": "vuln scripts send many HTTP requests"},
  {"filter": "tcp.port == 80", "min": 100, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 13354 frames (1..200000)
- PASS 'http.user_agent contains "Nmap Scripting Engine"' matches 1180 frame(s), expected 10..∞ [claim: NSE HTTP requests carry the NSE default User-Agent (nselib/http.lua)]
- PASS 'http.request' matches 1187 frame(s), expected 50..∞ [claim: vuln scripts send many HTTP requests]
- PASS 'tcp.port == 80' matches 13354 frame(s), expected 100..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim attack` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh attack` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `snortg2/kali-tools:20261205` | `sha256:1b3a473103e2` | — | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `ae22368773479c55…` | same |
| [`gen.sh`](../gen.sh) | `e6e9803298214393…` | same |
| [`victim.sh`](../victim.sh) | `dbee84d05b93a37c…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
|       https://seclists.org/fulldisclosure/2011/Aug/175
|       https://www.tenable.com/plugins/nessus/55976
|       https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-3192
|_      https://www.securityfocus.com/bid/49303
|_http-stored-xss: Couldn't find any stored XSS vulnerabilities.
| http-enum: 
|   /admin/: Possible admin folder
|   /admin/index.html: Possible admin folder
|_  /robots.txt: Robots file
|_http-csrf: Couldn't find any CSRF vulnerabilities.
|_http-dombased-xss: Couldn't find any DOM based XSS.
MAC Address: 42:11:7C:C5:5F:63 (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 67.33 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091221.sg2_nmap_vuln`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
