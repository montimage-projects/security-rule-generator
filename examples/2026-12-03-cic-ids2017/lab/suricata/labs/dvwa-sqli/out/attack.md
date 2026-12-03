# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:40:59Z; regenerate with: cyberlab doc <lab> attack.pcap -->

GET form: 15 payloads in /vulnerabilities/sqli/?id= within about a minute (quote probe, OR tautologies, ORDER BY, UNION SELECT of version, schema and the users table); DVWA answers with a MariaDB syntax error and with the dumped password hashes; rules 1094020 (SQLi in http.uri) and 1094022 (SQL syntax error in the reply) fire.

| | |
|---|---|
| Mission | Traces of a short SQL injection burst against the real DVWA by a Selenium-driven browser (SQL Injection page over GET, blind page, POST at security medium) and of ordinary use, for Suricata rules 1094020-1094022 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7](https://capec.mitre.org/data/definitions/7.html) |
| Lab | `dvwa-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:35:43Z |
| Frames | 181 (ether, pcap) |
| Duration | 19.983372 seconds (first packet 2026-12-03 10:35:07.759496 UTC) |
| Size | 125670 bytes |
| SHA-256 | `29e3d16af985838b65abf15d1b6d64ce2faa7d3ea8745ab5a664bfcc8c097b4e` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "113 frames" --> n1
  n1 -- "68 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `b6:e8:30:50:d9:1b` | `generator` (built from `generator-image/`) | 113 | 68 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `7e:63:66:2b:58:22` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 68 | 113 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (https://attack.mitre.org/techniques/T1190/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection |
| Attack pattern (CAPEC) | [CAPEC-7](https://capec.mitre.org/data/definitions/7.html) | Blind SQL Injection (capec.mitre.org, fetched 2026-12-03) |
| Other | — | CVE: none — DVWA is deliberately vulnerable |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-66 execution flow (probe with a quote, find the column count with ORDER BY, extract with UNION SELECT) and CAPEC-7 (boolean and time conditions) → Selenium types each payload into the id field; at medium level the drop-down's option value is rewritten, as an intercepting proxy would

## What it contains

- **Protocol:** HTTP over TCP 80 (cleartext)
- **Made for:** suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094020, 1094021, 1094022; suricata.sh probe http
- **Mission scope:** SQL injection in HTTP requests to DVWA's sqli and sqli_blind pages, by a Selenium-driven browser, for Suricata rules
- **Requested:** 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-blind.pcap, attack-post.pcap, benign.pcap

### Exchange

30 of 181 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 50000 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.006 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.290 s TCP 50004 → 80 [SYN]
  p0->>p1: [14] 0.296 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [16] 0.298 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [18] 0.305 s TCP 50012 → 80 [SYN]
  p0->>p1: [21] 0.320 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.321 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.321 s TCP 50014 → 80 [SYN]
  p0->>p1: [26] 0.322 s TCP 50020 → 80 [SYN]
  p0->>p1: [29] 0.322 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.323 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p1-->>p0: [32] 0.323 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [35] 0.323 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [37] 0.323 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [39] 0.323 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.327 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.328 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.350 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.350 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.430 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.452 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.454 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.455 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.487 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.488 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.493 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [55] 1.493 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [56] 1.493 s TCP HTTP/1.1 200 OK
  Note over p0,p1: 151 more frame(s) not drawn, 82 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [51, 16, 9, 6, 0, 14, 8, 11, 6, 6, 6, 3, 3, 6, 6, 6, 6, 6, 6, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 92
  "TCP" : 89
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:181 bytes:122750
  ip                                     frames:181 bytes:122750
    tcp                                  frames:181 bytes:122750
      http                               frames:92 bytes:109540
        data-text-lines                  frames:38 bytes:69677
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:2 bytes:1601
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                68 90 kB         113 31 kB         181 122 kB        0.000000000        19.9834
```

Packets (first 40 of 181) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 50000 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811153158 TSecr=0 WS=128
    2   0.000015   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50000 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127489797 TSecr=2811153158 WS=128
    3   0.000029   172.22.0.2 → 172.22.0.1   TCP 66 50000 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811153158 TSecr=4127489797
    4   0.000063   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000074   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50000 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127489797 TSecr=2811153158
    6   0.005535   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.005547   172.22.0.2 → 172.22.0.1   TCP 66 50000 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2811153163 TSecr=4127489802
    8   0.005582   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50000 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127489802 TSecr=2811153163
    9   0.005777   172.22.0.2 → 172.22.0.1   TCP 66 50000 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2811153163 TSecr=4127489802
   10   0.005786   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50000 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127489802 TSecr=2811153163
   11   0.290355   172.22.0.2 → 172.22.0.1   TCP 74 50004 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811153448 TSecr=0 WS=128
   12   0.290379   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50004 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127490087 TSecr=2811153448 WS=128
   13   0.290397   172.22.0.2 → 172.22.0.1   TCP 66 50004 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811153448 TSecr=4127490087
   14   0.295638   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.295689   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50004 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127490092 TSecr=2811153453
   16   0.297908   172.22.0.1 → 172.22.0.2   HTTP 2207 HTTP/1.1 200 OK  (text/html)
   17   0.297948   172.22.0.2 → 172.22.0.1   TCP 66 50004 → 80 [ACK] Seq=439 Ack=2142 Win=68480 Len=0 TSval=2811153456 TSecr=4127490094
   18   0.305130   172.22.0.2 → 172.22.0.1   TCP 74 50012 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811153463 TSecr=0 WS=128
   19   0.305164   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50012 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127490102 TSecr=2811153463 WS=128
   20   0.305193   172.22.0.2 → 172.22.0.1   TCP 66 50012 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811153463 TSecr=4127490102
   21   0.320028   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.320503   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.321035   172.22.0.2 → 172.22.0.1   TCP 74 50014 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811153479 TSecr=0 WS=128
   24   0.321067   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50014 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127490118 TSecr=2811153479 WS=128
   25   0.321099   172.22.0.2 → 172.22.0.1   TCP 66 50014 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811153479 TSecr=4127490118
   26   0.321588   172.22.0.2 → 172.22.0.1   TCP 74 50020 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811153479 TSecr=0 WS=128
   27   0.321612   172.22.0.1 → 172.22.0.2   TCP 74 80 → 50020 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127490118 TSecr=2811153479 WS=128
   28   0.321637   172.22.0.2 → 172.22.0.1   TCP 66 50020 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811153479 TSecr=4127490118
   29   0.322026   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.322060   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50012 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127490119 TSecr=2811153480
   31   0.322785   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.322797   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   33   0.322808   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50014 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127490119 TSecr=2811153480
   34   0.322816   172.22.0.2 → 172.22.0.1   TCP 66 50012 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2811153480 TSecr=4127490119
   35   0.323131   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   36   0.323148   172.22.0.2 → 172.22.0.1   TCP 66 50014 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2811153481 TSecr=4127490120
   37   0.323161   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   38   0.323180   172.22.0.1 → 172.22.0.2   TCP 66 80 → 50020 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127490120 TSecr=2811153481
   39   0.323485   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.323509   172.22.0.2 → 172.22.0.1   TCP 66 50020 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2811153481 TSecr=4127490120
… 141 more
```

</details>

## Mechanism: DVWA SQL injection (GET, blind, POST)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that types SQL-injection payloads into DVWA's SQL Injection pages; the victim is the `victim` service, the real DVWA 1.10 with MariaDB. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA + MariaDB)
  A->>V: GET /vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users#
  V-->>A: MariaDB syntax error, or the dumped password hashes
```

How it works: the `id` parameter is concatenated into a SQL query; a quote and SQL keywords change the query to return extra rows or raise an error. What a detector keys on: SQL constructs (a quote with OR/AND, `UNION SELECT`, `ORDER BY`, `#`/`-- ` comments, `SLEEP(`) in the URI (rule 1094020) or the decoded form body (rule 1094021), and the MariaDB error / data leak in the response (rule 1094022). Chrome encodes spaces in a GET form as `+`.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 15 payloads in ~1 min
    A->>V: GET /vulnerabilities/sqli/?id=<payload>
    V-->>A: SQL syntax error / First name:.. Surname:.. / password hashes
  end
```
15 injection payloads within about a minute (a short burst); rules 1094020 and 1094022 fire.

### References

- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique the Web Attack - SQL Injection capture is labelled with
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7 Blind SQL Injection](https://capec.mitre.org/data/definitions/7.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "min": 15, "claim": "15 payloads"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\" && lower(http.request.uri) contains \"union\"", "min": 7, "claim": "UNION SELECT extraction"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "window": 120, "min": 15, "claim": "a short burst: all 15 within 120 s"},
  {"filter": "http.file_data contains \"You have an error in your SQL syntax\"", "min": 1, "claim": "MariaDB syntax error reply"},
  {"filter": "http.file_data contains \"5f4dcc3b5aa765d61d8327deb882cf99\"", "min": 1, "claim": "the users table is dumped"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 181 frames (1..20000)
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 15 frame(s), expected 15..∞ [claim: 15 payloads]
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id=" && lower(http.request.uri) contains "union"' matches 7 frame(s), expected 7..∞ [claim: UNION SELECT extraction]
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 15 frame(s), at most 15 in any 120 s window, expected 15..∞ in 120 s [claim: a short burst: all 15 within 120 s]
- PASS 'http.file_data contains "You have an error in your SQL syntax"' matches 1 frame(s), expected 1..∞ [claim: MariaDB syntax error reply]
- PASS 'http.file_data contains "5f4dcc3b5aa765d61d8327deb882cf99"' matches 2 frame(s), expected 1..∞ [claim: the users table is dumped]
- PASS 'http' matches 92 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real browser shows how it encodes the payloads, and the real DVWA and MariaDB give the error reply
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py sqli attack` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| `cyberlab-dvwa-sqli-generator:latest` | `sha256:fd4c7d2e2089` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `28ba7dd43d48582d…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `a733c9a29bfb5f3f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done sqli attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
