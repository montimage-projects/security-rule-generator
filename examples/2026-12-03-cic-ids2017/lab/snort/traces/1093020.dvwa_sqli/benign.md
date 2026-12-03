# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:32Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Ids 1-5 and 1, 3, 7 on the same pages, and names with quotes and SQL words (O'Brien, "Rock 'n' roll and blues", "union select menu", "it's 1=1 simple") on the XSS page.

| | |
|---|---|
| Mission | Produce a short SQL-injection burst against DVWA driven by a real browser through Selenium, and a benign trace of ordinary ids and free text |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `1093020.dvwa_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:17:29Z |
| Frames | 184 (ether, pcap) |
| Duration | 39.657714 seconds (first packet 2026-12-03 09:16:33.388687 UTC) |
| Size | 134418 bytes |
| SHA-256 | `d5bc0a33806bb0ab539cbdd54d7422774feb9a12adac7f2c07a9ac2f0ca26313` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.24.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.24.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.24.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.24.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "115 frames" --> n1
  n1 -- "69 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `c2:cf:bf:e9:67:76` | `generator` (built from `generator-image/`) | 115 | 69 | Docker, while the lab ran |
| Server | `172.24.0.1` | `56:c1:f9:83:11:8d` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 69 | 115 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (attack.mitre.org/techniques/T1190/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (capec.mitre.org, fetched 2026-12-03) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA sources fetched 2026-12-03 (vulnerabilities/sqli and sqli_blind low.php: id is put between quotes in the query, errors printed) -> a Selenium 4 script types classic manual payloads in the User ID field and clicks Submit, one every 1-2 s, about a minute in all

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093020, 1093021, 1093022
- **Mission scope:** SQL injection typed into DVWA's SQL Injection and SQL Injection (Blind) pages over cleartext HTTP (TCP 80) through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093020-1093022 (issue #90, CIC-IDS2017 "Web Attack - SQL Injection", short attack, DVWA attacked with an in-house Selenium framework)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Web Attack - SQL Injection -> attack.pcap, benign.pcap

### Exchange

30 of 184 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 40984 → 80 [SYN]
  p0->>p1: [4] 0.004 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.008 s TCP 40992 → 80 [SYN]
  p1-->>p0: [9] 0.010 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.023 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.023 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.023 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.024 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.024 s TCP 80 → 40992 [PSH, ACK]
  p1-->>p0: [19] 0.024 s TCP 80 → 40992 [PSH, ACK]
  p1-->>p0: [21] 0.024 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.049 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.049 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [27] 0.067 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [28] 0.070 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.075 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.075 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.076 s TCP 41002 → 80 [SYN]
  p0->>p1: [35] 0.076 s TCP 41018 → 80 [SYN]
  p0->>p1: [38] 0.076 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.077 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.077 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.077 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.078 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [46] 0.078 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.079 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.080 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.192 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.210 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.211 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 154 more frame(s) not drawn, 82 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34", "36", "38"]
  y-axis "frames"
  bar [58, 9, 30, 6, 0, 6, 6, 6, 0, 6, 6, 6, 0, 6, 6, 6, 0, 6, 8, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 94
  "TCP" : 90
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:184 bytes:131450
  ip                                     frames:184 bytes:131450
    tcp                                  frames:184 bytes:131450
      http                               frames:94 bytes:116734
        data-text-lines                  frames:37 bytes:76167
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:3 bytes:2401
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                69 99 kB         115 32 kB         184 131 kB        0.000000000        39.6577
```

Packets (first 40 of 184) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 40984 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240831985 TSecr=0 WS=128
    2   0.000022   172.24.0.1 → 172.24.0.2   TCP 74 80 → 40984 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181418441 TSecr=3240831985 WS=128
    3   0.000040   172.24.0.2 → 172.24.0.1   TCP 66 40984 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240831985 TSecr=181418441
    4   0.003671   172.24.0.2 → 172.24.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.003706   172.24.0.1 → 172.24.0.2   TCP 66 80 → 40984 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=181418444 TSecr=3240831988
    6   0.007514   172.24.0.2 → 172.24.0.1   TCP 74 40992 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240831992 TSecr=0 WS=128
    7   0.007545   172.24.0.1 → 172.24.0.2   TCP 74 80 → 40992 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181418448 TSecr=3240831992 WS=128
    8   0.007567   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240831992 TSecr=181418448
    9   0.009744   172.24.0.1 → 172.24.0.2   HTTP 1259 HTTP/1.1 200 OK  (text/html)
   10   0.009773   172.24.0.2 → 172.24.0.1   TCP 66 40984 → 80 [ACK] Seq=439 Ack=1194 Win=67072 Len=0 TSval=3240831995 TSecr=181418450
   11   0.022962   172.24.0.2 → 172.24.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.023366   172.24.0.1 → 172.24.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.023426   172.24.0.2 → 172.24.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.023459   172.24.0.1 → 172.24.0.2   TCP 66 80 → 40992 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=181418464 TSecr=3240832008
   15   0.023844   172.24.0.1 → 172.24.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.023874   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=3240832009 TSecr=181418465
   17   0.023881   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 40992 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=181418465 TSecr=3240832008 [TCP segment of a reassembled PDU]
   18   0.023891   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=3240832009 TSecr=181418465
   19   0.023895   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 40992 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=181418465 TSecr=3240832008 [TCP segment of a reassembled PDU]
   20   0.023903   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=3240832009 TSecr=181418465
   21   0.023906   172.24.0.1 → 172.24.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.023914   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=3240832009 TSecr=181418465
   23   0.048736   172.24.0.2 → 172.24.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.048911   172.24.0.1 → 172.24.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.048939   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=3240832034 TSecr=181418490
   26   0.063753   172.24.0.2 → 172.24.0.1   TCP 66 40984 → 80 [ACK] Seq=823 Ack=1935 Win=69888 Len=0 TSval=3240832049 TSecr=181418464
   27   0.067399   172.24.0.2 → 172.24.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   28   0.070152   172.24.0.1 → 172.24.0.2   HTTP 2068 HTTP/1.1 200 OK  (text/html)
   29   0.070194   172.24.0.2 → 172.24.0.1   TCP 66 40992 → 80 [ACK] Seq=1380 Ack=13084 Win=91776 Len=0 TSval=3240832055 TSecr=181418511
   30   0.074913   172.24.0.2 → 172.24.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.075229   172.24.0.1 → 172.24.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.075577   172.24.0.2 → 172.24.0.1   TCP 74 41002 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240832060 TSecr=0 WS=128
   33   0.075600   172.24.0.1 → 172.24.0.2   TCP 74 80 → 41002 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181418516 TSecr=3240832060 WS=128
   34   0.075621   172.24.0.2 → 172.24.0.1   TCP 66 41002 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240832060 TSecr=181418516
   35   0.075983   172.24.0.2 → 172.24.0.1   TCP 74 41018 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240832061 TSecr=0 WS=128
   36   0.076001   172.24.0.1 → 172.24.0.2   TCP 74 80 → 41018 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181418517 TSecr=3240832061 WS=128
   37   0.076019   172.24.0.2 → 172.24.0.1   TCP 66 41018 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240832061 TSecr=181418517
   38   0.076253   172.24.0.2 → 172.24.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.076520   172.24.0.1 → 172.24.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.076542   172.24.0.2 → 172.24.0.1   TCP 66 40984 → 80 [ACK] Seq=1193 Ack=2750 Win=71296 Len=0 TSval=3240832061 TSecr=181418517
… 144 more
```

</details>

## Mechanism: SQL injection against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80 with MySQL, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA + MySQL)
  A->>V: GET /vulnerabilities/sqli/?id=1'&Submit=Submit
  V-->>A: You have an error in your SQL syntax
  A->>V: GET ?id=1' union select user, password from users#
  V-->>A: user names and password hashes
```

DVWA's SQL Injection page builds SELECT first_name, last_name FROM users WHERE user_id = '$id' from the id parameter and prints MySQL errors; the Blind page runs the same query and only says whether the user exists. The attacker closes the quote and appends boolean tests, ORDER BY, UNION SELECT, a SLEEP or a subquery. A detector looks for SQL syntax after a quote, UNION SELECT and injection functions in the decoded URI, and for the MySQL error text in the reply.

### In this trace

```mermaid
sequenceDiagram
  participant C as User (Selenium)
  participant V as DVWA
  C->>V: id=1..5 and 1, 3, 7
  C->>V: names O'Brien, union select menu, it's 1=1 simple (xss_r page)
```

### References

- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) - quoted id, mysqli_error printed
- [DVWA sqli_blind low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli_blind/source/low.php) - blind variant
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) - SQL Injection

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "min": 5, "claim": "SQLi page used normally"},
  {"filter": "http.request.uri contains \"O%27Brien\"", "min": 1, "claim": "quote in a name (near miss)"},
  {"filter": "http.request.uri contains \"union+select+menu\"", "min": 1, "claim": "SQL words in free text (near miss)"},
  {"filter": "http.file_data contains \"You have an error in your SQL syntax\"", "max": 0, "claim": "no SQL error"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 184 frames (1..30000)
- PASS 'http.request' matches 47 frame(s), expected 15..∞
- PASS 'http' matches 94 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 5 frame(s), expected 5..∞ [claim: SQLi page used normally]
- PASS 'http.request.uri contains "O%27Brien"' matches 1 frame(s), expected 1..∞ [claim: quote in a name (near miss)]
- PASS 'http.request.uri contains "union+select+menu"' matches 1 frame(s), expected 1..∞ [claim: SQL words in free text (near miss)]
- PASS 'http.file_data contains "You have an error in your SQL syntax"' matches 0 frame(s), expected 0..0 [claim: no SQL error]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - DVWA is runnable; Selenium gives the real browser encoding; the error reply needs the real MySQL
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| `cyberlab-1093020-dvwa-sqli-generator:latest` | `sha256:fa011ee50672` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `39489235ab8da292…` | same |
| [`gen/dvwa_selenium.py`](../gen/dvwa_selenium.py) | `5a1262aabd868321…` | same |
| [`gen/run.py`](../gen/run.py) | `e9b2dcce4833077a…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093020.dvwa_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
