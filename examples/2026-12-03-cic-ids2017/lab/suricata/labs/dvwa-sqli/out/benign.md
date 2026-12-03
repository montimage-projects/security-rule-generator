# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:40:59Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Ids 1-5 on both pages, names and a guestbook message with SQL words used as words (O'Brien, select a size, union station); rules 1094020-1094022 stay silent.

| | |
|---|---|
| Mission | Traces of a short SQL injection burst against the real DVWA by a Selenium-driven browser (SQL Injection page over GET, blind page, POST at security medium) and of ordinary use, for Suricata rules 1094020-1094022 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7](https://capec.mitre.org/data/definitions/7.html) |
| Lab | `dvwa-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:37:41Z |
| Frames | 175 (ether, pcap) |
| Duration | 18.009073 seconds (first packet 2026-12-03 10:37:07.427455 UTC) |
| Size | 125460 bytes |
| SHA-256 | `b1d2684d289578769e17f3c53ca9c0b26880e2905337c81c07bb33c036a6f1d5` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "109 frames" --> n1
  n1 -- "66 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `8a:72:81:31:90:9b` | `generator` (built from `generator-image/`) | 109 | 66 | Docker, while the lab ran |
| Server | `172.22.0.1` | `fe:5a:d7:b3:64:de` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 66 | 109 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 175 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 41996 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.004 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.213 s TCP 41998 → 80 [SYN]
  p0->>p1: [14] 0.216 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [16] 0.216 s TCP 42000 → 80 [SYN]
  p1-->>p0: [19] 0.218 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.229 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.230 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.230 s TCP 42016 → 80 [SYN]
  p0->>p1: [26] 0.230 s TCP 42032 → 80 [SYN]
  p0->>p1: [29] 0.231 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.231 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p1-->>p0: [33] 0.231 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [35] 0.231 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [37] 0.231 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [39] 0.232 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.233 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.233 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.251 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.251 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.341 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.362 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.364 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.365 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.342 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.344 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.351 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [55] 1.351 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [56] 1.351 s HTTP HTTP/1.1 200 OK  (text/css)
  Note over p0,p1: 145 more frame(s) not drawn, 80 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [51, 16, 9, 6, 3, 11, 8, 11, 6, 6, 6, 6, 3, 3, 6, 6, 6, 6, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 88
  "TCP" : 87
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:175 bytes:122636
  ip                                     frames:175 bytes:122636
    tcp                                  frames:175 bytes:122636
      http                               frames:88 bytes:109558
        data-text-lines                  frames:36 bytes:71208
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:3 bytes:2439
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                66 92 kB         109 30 kB         175 122 kB        0.000000000        18.0091
```

Packets (first 40 of 175) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 41996 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811272825 TSecr=0 WS=128
    2   0.000012   172.22.0.1 → 172.22.0.2   TCP 74 80 → 41996 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127609465 TSecr=2811272825 WS=128
    3   0.000023   172.22.0.2 → 172.22.0.1   TCP 66 41996 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811272826 TSecr=4127609465
    4   0.000046   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000054   172.22.0.1 → 172.22.0.2   TCP 66 80 → 41996 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127609465 TSecr=2811272826
    6   0.003990   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.004004   172.22.0.2 → 172.22.0.1   TCP 66 41996 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2811272830 TSecr=4127609469
    8   0.004040   172.22.0.1 → 172.22.0.2   TCP 66 80 → 41996 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127609469 TSecr=2811272830
    9   0.004305   172.22.0.2 → 172.22.0.1   TCP 66 41996 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2811272830 TSecr=4127609469
   10   0.004319   172.22.0.1 → 172.22.0.2   TCP 66 80 → 41996 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127609469 TSecr=2811272830
   11   0.212766   172.22.0.2 → 172.22.0.1   TCP 74 41998 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811273038 TSecr=0 WS=128
   12   0.212790   172.22.0.1 → 172.22.0.2   TCP 74 80 → 41998 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127609677 TSecr=2811273038 WS=128
   13   0.212810   172.22.0.2 → 172.22.0.1   TCP 66 41998 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811273038 TSecr=4127609677
   14   0.215971   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.216001   172.22.0.1 → 172.22.0.2   TCP 66 80 → 41998 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127609681 TSecr=2811273041
   16   0.216432   172.22.0.2 → 172.22.0.1   TCP 74 42000 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811273042 TSecr=0 WS=128
   17   0.216445   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42000 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127609681 TSecr=2811273042 WS=128
   18   0.216454   172.22.0.2 → 172.22.0.1   TCP 66 42000 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811273042 TSecr=4127609681
   19   0.217882   172.22.0.1 → 172.22.0.2   HTTP 2209 HTTP/1.1 200 OK  (text/html)
   20   0.217905   172.22.0.2 → 172.22.0.1   TCP 66 41998 → 80 [ACK] Seq=439 Ack=2144 Win=68480 Len=0 TSval=2811273043 TSecr=4127609682
   21   0.229320   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.229748   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.229944   172.22.0.2 → 172.22.0.1   TCP 74 42016 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811273055 TSecr=0 WS=128
   24   0.229973   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42016 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127609695 TSecr=2811273055 WS=128
   25   0.229996   172.22.0.2 → 172.22.0.1   TCP 66 42016 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811273056 TSecr=4127609695
   26   0.230315   172.22.0.2 → 172.22.0.1   TCP 74 42032 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811273056 TSecr=0 WS=128
   27   0.230331   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42032 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127609695 TSecr=2811273056 WS=128
   28   0.230350   172.22.0.2 → 172.22.0.1   TCP 66 42032 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811273056 TSecr=4127609695
   29   0.230588   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.230612   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42000 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127609695 TSecr=2811273056
   31   0.231179   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.231201   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42016 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127609696 TSecr=2811273057
   33   0.231225   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   34   0.231253   172.22.0.2 → 172.22.0.1   TCP 66 42000 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2811273057 TSecr=4127609696
   35   0.231284   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   36   0.231300   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42032 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127609696 TSecr=2811273057
   37   0.231422   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   38   0.231442   172.22.0.2 → 172.22.0.1   TCP 66 42016 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2811273057 TSecr=4127609696
   39   0.231575   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.231588   172.22.0.2 → 172.22.0.1   TCP 66 42032 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2811273057 TSecr=4127609696
… 135 more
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
  participant U as User
  participant V as DVWA
  U->>V: ids 1-5 on both pages, names and a message with "union"/"select" as words
```
Ordinary ids and look-alike words (O'Brien, "select a size", "union station"); rules 1094020-1094022 stay silent.

### References

- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique the Web Attack - SQL Injection capture is labelled with
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7 Blind SQL Injection](https://capec.mitre.org/data/definitions/7.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "min": 6, "claim": "ordinary ids"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli_blind/?id=\"", "min": 3, "claim": "ordinary ids on the blind page"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli\" && (http.request.uri contains \"%27\" || lower(http.request.uri) contains \"union\")", "max": 0, "claim": "no injection in the id field"},
  {"filter": "http.file_data contains \"error in your SQL syntax\"", "max": 0, "claim": "no SQL error"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 175 frames (1..20000)
- PASS 'http' matches 88 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 6 frame(s), expected 6..∞ [claim: ordinary ids]
- PASS 'http.request.uri contains "/vulnerabilities/sqli_blind/?id="' matches 3 frame(s), expected 3..∞ [claim: ordinary ids on the blind page]
- PASS 'http.request.uri contains "/vulnerabilities/sqli" && (http.request.uri contains "%27" || lower(http.request.uri) contains "union")' matches 0 frame(s), expected 0..0 [claim: no injection in the id field]
- PASS 'http.file_data contains "error in your SQL syntax"' matches 0 frame(s), expected 0..0 [claim: no SQL error]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real browser shows how it encodes the payloads, and the real DVWA and MariaDB give the error reply
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py sqli benign` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| `cyberlab-dvwa-sqli-generator:latest` | `sha256:e94e5eddc16e` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `28ba7dd43d48582d…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `a733c9a29bfb5f3f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done sqli benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
