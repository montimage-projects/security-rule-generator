# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:52Z; regenerate with: cyberlab doc <lab> attack.pcap -->

-sS -sV --script vuln: SYNs to 1024 ports, NSE User-Agent requests and /nmaplowercheck (the /nice%20ports -sV probe is sent only when earlier probes do not identify the service); rule 353 fires, rule 354: 20 distinct ports in 5 s; fires.

| | |
|---|---|
| Mission | nmap vulnerability scan (port scan, version detection, NSE vuln scripts) of a web server, plus normal browsing as benign |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Lab | `mmt-g2-353-nmap-vuln` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:44:31Z |
| Frames | 15395 (ether, pcap) |
| Duration | 66.309541 seconds (first packet 2026-12-05 20:43:20.772136 UTC) |
| Size | 2218476 bytes |
| SHA-256 | `dc9d2d25301f3bcd1dffc2e0c1fd77fb7bb493fd95b528eb67832cdc3e734f71` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.27.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "7857 frames" --> n1
  n1 -- "7538 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `8e:ab:e4:b7:00:96` | `generator` (built from `generator-image/`) | 7857 | 7538 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `02:4e:2e:dc:f5:7e` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 7538 | 7857 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Vulnerability Scanning (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap reference guide: -sS, -sV, --script vuln → one scan of the lab victim

## What it contains

- **Protocol:** TCP 1-1024, HTTP over TCP 80
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 353 (NSE/sV HTTP probe strings) and 354 (port scan)
- **Mission scope:** nmap vulnerability scanning against nginx, for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

30 of 15395 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 40947 → 445 [SYN]
  p1-->>p0: [2] 0.000 s TCP 445 → 40947 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 40947 → 22 [SYN]
  p1-->>p0: [4] 0.000 s TCP 22 → 40947 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 40947 → 23 [SYN]
  p1-->>p0: [6] 0.000 s TCP 23 → 40947 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 40947 → 25 [SYN]
  p1-->>p0: [8] 0.000 s TCP 25 → 40947 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 40947 → 113 [SYN]
  p1-->>p0: [10] 0.000 s TCP 113 → 40947 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 40947 → 993 [SYN]
  p1-->>p0: [12] 0.000 s TCP 993 → 40947 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 40947 → 256 [SYN]
  p1-->>p0: [14] 0.000 s TCP 256 → 40947 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 40947 → 443 [SYN]
  p1-->>p0: [16] 0.000 s TCP 443 → 40947 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 40947 → 21 [SYN]
  p1-->>p0: [18] 0.000 s TCP 21 → 40947 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 40947 → 139 [SYN]
  p1-->>p0: [20] 0.000 s TCP 139 → 40947 [RST, ACK]
  p0->>p1: [21] 0.000 s TCP 40947 → 199 [SYN]
  p1-->>p0: [22] 0.000 s TCP 199 → 40947 [RST, ACK]
  p0->>p1: [23] 0.000 s TCP 40947 → 995 [SYN]
  p1-->>p0: [24] 0.000 s TCP 995 → 40947 [RST, ACK]
  p0->>p1: [25] 0.000 s TCP 40947 → 587 [SYN]
  p1-->>p0: [26] 0.000 s TCP 587 → 40947 [RST, ACK]
  p0->>p1: [27] 0.000 s TCP 40947 → 135 [SYN]
  p1-->>p0: [28] 0.000 s TCP 135 → 40947 [RST, ACK]
  p0->>p1: [29] 0.000 s TCP 40947 → 53 [SYN]
  p1-->>p0: [30] 0.000 s TCP 53 → 40947 [RST, ACK]
  Note over p0,p1: 15365 more frame(s) not drawn, 9135 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65"]
  y-axis "frames"
  bar [2052, 1937, 821, 378, 352, 275, 309, 334, 333, 374, 373, 369, 374, 7114]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 12672
  "HTTP" : 2719
  "HTTP/XML" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:15395 bytes:1972132
  ip                                     frames:15395 bytes:1972132
    tcp                                  frames:15395 bytes:1972132
      http                               frames:2723 bytes:1078144
        data-text-lines                  frames:1420 bytes:579156
          tcp.segments                   frames:299 bytes:144807
            http                         frames:265 bytes:127679
          http                           frames:19 bytes:27169
            data-text-lines              frames:19 bytes:27169
        xml                              frames:4 bytes:1808
        urlencoded-form                  frames:3 bytes:1639
        amf                              frames:12 bytes:12786
          _ws.malformed                  frames:12 bytes:12786
          tcp.segments                   frames:1 bytes:286
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1              7538 1059 kB      7857 912 kB      15395 1972 kB       0.000000000        66.3095
```

Packets (first 40 of 15395) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000016   172.27.0.1 → 172.27.0.2   TCP 54 445 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000027   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000030   172.27.0.1 → 172.27.0.2   TCP 54 22 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000036   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000038   172.27.0.1 → 172.27.0.2   TCP 54 23 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000044   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    8   0.000047   172.27.0.1 → 172.27.0.2   TCP 54 25 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000052   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   10   0.000056   172.27.0.1 → 172.27.0.2   TCP 54 113 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000062   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   12   0.000066   172.27.0.1 → 172.27.0.2   TCP 54 993 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000072   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 256 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   14   0.000074   172.27.0.1 → 172.27.0.2   TCP 54 256 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000080   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   16   0.000082   172.27.0.1 → 172.27.0.2   TCP 54 443 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000087   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   18   0.000090   172.27.0.1 → 172.27.0.2   TCP 54 21 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000097   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 139 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   20   0.000100   172.27.0.1 → 172.27.0.2   TCP 54 139 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000128   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   22   0.000131   172.27.0.1 → 172.27.0.2   TCP 54 199 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000135   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 995 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   24   0.000138   172.27.0.1 → 172.27.0.2   TCP 54 995 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25   0.000142   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   26   0.000145   172.27.0.1 → 172.27.0.2   TCP 54 587 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.000150   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   28   0.000153   172.27.0.1 → 172.27.0.2   TCP 54 135 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.000157   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   30   0.000160   172.27.0.1 → 172.27.0.2   TCP 54 53 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   31   0.000165   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   32   0.000168   172.27.0.1 → 172.27.0.2   TCP 54 143 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   33   0.000173   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   34   0.000186   172.27.0.1 → 172.27.0.2   TCP 58 80 → 40947 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   35   0.000191   172.27.0.2 → 172.27.0.1   TCP 54 40947 → 80 [RST] Seq=1 Win=0 Len=0
   36   0.000196   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000199   172.27.0.1 → 172.27.0.2   TCP 54 110 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000205   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 554 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000207   172.27.0.1 → 172.27.0.2   TCP 54 554 → 40947 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000212   172.27.0.2 → 172.27.0.1   TCP 58 40947 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 15355 more
```

</details>

## Mechanism: nmap vulnerability scan (T1595.002)

**Who is who:** the scanner is the lab's `generator` service (nmap 7.93); the victim is the `victim` service (nginx 1.27 on TCP 80). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant N as Scanner (nmap)
  participant V as Web server (nginx)
  N->>V: SYN to ports 1-1024
  V-->>N: RST (closed) or SYN-ACK (80)
  N->>V: -sV probes on 80: GET / HTTP/1.0, OPTIONS, GET /nice%20ports%2C/Tri%6Eity.txt%2ebak
  N->>V: NSE vuln scripts: GET /nmaplowercheck..., User-Agent Nmap Scripting Engine
  V-->>N: 200 / 404
```

A vulnerability scan first finds open ports, then identifies the software on each (version detection) and runs checks for known flaws. nmap's -sV sends fixed probe strings from nmap-service-probes (the FourOhFourRequest probe asks for /nice%20ports%2C/Tri%6Eity.txt%2ebak), and every NSE HTTP script uses nselib/http.lua, whose default User-Agent is "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" and whose 404 check asks for /nmaplowercheck<time>, /NmapUpperCheck<time> and /Nmap/folder/check<time>. A detector keys on those strings and on one source touching many ports in seconds.

### In this trace

```mermaid
sequenceDiagram
  participant N as generator (nmap)
  participant V as victim (nginx)
  N->>V: 1024 SYN probes
  N->>V: -sV probes and NSE vuln requests on 80
```

### References

- [T1595.002 Vulnerability Scanning](https://attack.mitre.org/techniques/T1595/002/)
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua)
- [nmap-service-probes](https://github.com/nmap/nmap/blob/master/nmap-service-probes)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 1000, "claim": "SYN scan of ports 1-1024"},
  {"filter": "http.user_agent contains \"Nmap Scripting Engine\"", "min": 5, "claim": "NSE http library default User-Agent (nselib/http.lua)"},
  {"filter": "http.request.uri contains \"nmaplowercheck\"", "min": 1, "claim": "NSE 404 check (http.lua identify_404)"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 15395 frames (1..40000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 2196 frame(s) with 1024 distinct tcp.dstport value(s), expected 1000..∞ [claim: SYN scan of ports 1-1024]
- PASS 'http.user_agent contains "Nmap Scripting Engine"' matches 1163 frame(s), expected 5..∞ [claim: NSE http library default User-Agent (nselib/http.lua)]
- PASS 'http.request.uri contains "nmaplowercheck"' matches 1 frame(s), expected 1..∞ [claim: NSE 404 check (http.lua identify_404)]
- PASS 'http' matches 2723 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real nmap against a real web server
- **Server/client:** nmap 7.93 (Debian 12 package) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e; nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim attack` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-mmt-g2-353-nmap-vuln-generator:latest` | `sha256:0c31458646e0` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3bbbed3ec2c1f774…` | same |
| [`gen.sh`](../gen.sh) | `f39c4e4cd611e908…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `a0fe349f94b9814a…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
|     IDs:  BID:49303  CVE:CVE-2011-3192
|       The Apache web server is vulnerable to a denial of service attack when numerous
|       overlapping byte ranges are requested.
|     Disclosure date: 2011-08-19
|     References:
|       https://www.securityfocus.com/bid/49303
|       https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2011-3192
|       https://www.tenable.com/plugins/nessus/55976
|_      https://seclists.org/fulldisclosure/2011/Aug/175
|_http-dombased-xss: Couldn't find any DOM based XSS.
|_http-csrf: Couldn't find any CSRF vulnerabilities.
MAC Address: 02:4E:2E:DC:F5:7E (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 66.51 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-353-nmap-vuln`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
