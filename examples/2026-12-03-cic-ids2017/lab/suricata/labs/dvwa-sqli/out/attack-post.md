# attack-post.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:40:59Z; regenerate with: cyberlab doc <lab> attack-post.pcap -->

POST form: 5 numeric payloads (OR, UNION SELECT, ORDER BY, SLEEP) in the id body field at security medium; rule 1094021 (SQLi in the decoded form body) fires.

| | |
|---|---|
| Mission | Traces of a short SQL injection burst against the real DVWA by a Selenium-driven browser (SQL Injection page over GET, blind page, POST at security medium) and of ordinary use, for Suricata rules 1094020-1094022 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7](https://capec.mitre.org/data/definitions/7.html) |
| Lab | `dvwa-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:36:53Z |
| Frames | 122 (ether, pcap) |
| Duration | 9.459819 seconds (first packet 2026-12-03 10:36:29.004754 UTC) |
| Size | 75551 bytes |
| SHA-256 | `613c318520ac1439a2679f03ea6392a779b12bfde310b35e669901f6670d9974` |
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
  n0 -- "73 frames" --> n1
  n1 -- "49 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `ee:45:32:de:b9:22` | `generator` (built from `generator-image/`) | 73 | 49 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `da:c2:f4:5a:b4:c2` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 49 | 73 | Docker, while the lab ran |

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

30 of 122 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 49080 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.008 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.233 s TCP 49086 → 80 [SYN]
  p0->>p1: [14] 0.237 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [16] 0.238 s TCP 49100 → 80 [SYN]
  p1-->>p0: [19] 0.240 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.252 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.252 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.253 s TCP 49116 → 80 [SYN]
  p0->>p1: [26] 0.253 s TCP 49122 → 80 [SYN]
  p0->>p1: [29] 0.253 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.254 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p1-->>p0: [33] 0.254 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [35] 0.254 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [37] 0.254 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [39] 0.254 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.257 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.258 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.279 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.279 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.370 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.391 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.393 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.393 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.425 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.427 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.433 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [55] 1.434 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [56] 1.434 s HTTP HTTP/1.1 200 OK  (text/css)
  Note over p0,p1: 92 more frame(s) not drawn, 63 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9"]
  y-axis "frames"
  bar [51, 0, 10, 6, 0, 9, 0, 3, 3, 0, 10, 0, 12, 0, 10, 0, 2, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 70
  "HTTP" : 52
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:122 bytes:73575
  ip                                     frames:122 bytes:73575
    tcp                                  frames:122 bytes:73575
      http                               frames:52 bytes:61619
        data-text-lines                  frames:18 bytes:33761
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:7 bytes:5522
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                49 55 kB          73 18 kB         122 73 kB         0.000000000         9.4598
```

Packets (first 40 of 122) (`tshark -n -r attack-post.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 49080 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811234403 TSecr=0 WS=128
    2   0.000012   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49080 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127571042 TSecr=2811234403 WS=128
    3   0.000022   172.22.0.2 → 172.22.0.1   TCP 66 49080 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811234403 TSecr=4127571042
    4   0.000042   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000050   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49080 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127571042 TSecr=2811234403
    6   0.008184   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.008207   172.22.0.2 → 172.22.0.1   TCP 66 49080 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2811234411 TSecr=4127571050
    8   0.008272   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49080 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127571050 TSecr=2811234411
    9   0.008505   172.22.0.2 → 172.22.0.1   TCP 66 49080 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2811234411 TSecr=4127571050
   10   0.008517   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49080 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127571050 TSecr=2811234411
   11   0.233063   172.22.0.2 → 172.22.0.1   TCP 74 49086 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811234636 TSecr=0 WS=128
   12   0.233085   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49086 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127571275 TSecr=2811234636 WS=128
   13   0.233103   172.22.0.2 → 172.22.0.1   TCP 66 49086 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811234636 TSecr=4127571275
   14   0.237393   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.237428   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49086 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127571279 TSecr=2811234640
   16   0.238421   172.22.0.2 → 172.22.0.1   TCP 74 49100 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811234641 TSecr=0 WS=128
   17   0.238441   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49100 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127571280 TSecr=2811234641 WS=128
   18   0.238458   172.22.0.2 → 172.22.0.1   TCP 66 49100 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811234641 TSecr=4127571280
   19   0.239994   172.22.0.1 → 172.22.0.2   HTTP 2210 HTTP/1.1 200 OK  (text/html)
   20   0.240026   172.22.0.2 → 172.22.0.1   TCP 66 49086 → 80 [ACK] Seq=439 Ack=2145 Win=68480 Len=0 TSval=2811234643 TSecr=4127571282
   21   0.251986   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.252280   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.252589   172.22.0.2 → 172.22.0.1   TCP 74 49116 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811234655 TSecr=0 WS=128
   24   0.252609   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49116 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127571294 TSecr=2811234655 WS=128
   25   0.252628   172.22.0.2 → 172.22.0.1   TCP 66 49116 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811234655 TSecr=4127571294
   26   0.252946   172.22.0.2 → 172.22.0.1   TCP 74 49122 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811234656 TSecr=0 WS=128
   27   0.252960   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49122 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127571295 TSecr=2811234656 WS=128
   28   0.252975   172.22.0.2 → 172.22.0.1   TCP 66 49122 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811234656 TSecr=4127571295
   29   0.253203   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.253223   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49100 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127571295 TSecr=2811234656
   31   0.253777   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.253797   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49116 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127571296 TSecr=2811234657
   33   0.253821   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   34   0.253847   172.22.0.2 → 172.22.0.1   TCP 66 49100 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2811234657 TSecr=4127571296
   35   0.253882   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   36   0.253895   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49122 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127571296 TSecr=2811234657
   37   0.254094   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   38   0.254117   172.22.0.2 → 172.22.0.1   TCP 66 49116 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2811234657 TSecr=4127571296
   39   0.254191   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.254213   172.22.0.2 → 172.22.0.1   TCP 66 49122 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2811234657 TSecr=4127571296
… 82 more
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
  participant V as DVWA (security medium)
  loop 5 payloads, id in the POST body
    A->>V: POST /vulnerabilities/sqli/ id=<payload>
  end
```
5 POST payloads at security medium (the drop-down's option value rewritten, as a proxy would); rule 1094021 fires.

### References

- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique the Web Attack - SQL Injection capture is labelled with
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html), [CAPEC-7 Blind SQL Injection](https://capec.mitre.org/data/definitions/7.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && http.request.uri contains \"/vulnerabilities/sqli/\" && urlencoded-form.key == \"id\"", "min": 5, "claim": "5 POST payloads"},
  {"filter": "http.request.method == \"POST\" && lower(urlencoded-form.value) contains \"union\"", "min": 2, "claim": "UNION SELECT in the body"},
  {"filter": "http.file_data contains \"5f4dcc3b5aa765d61d8327deb882cf99\"", "min": 1, "claim": "the users table is dumped"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 122 frames (1..20000)
- PASS 'http.request.method == "POST" && http.request.uri contains "/vulnerabilities/sqli/" && urlencoded-form.key == "id"' matches 5 frame(s), expected 5..∞ [claim: 5 POST payloads]
- PASS 'http.request.method == "POST" && lower(urlencoded-form.value) contains "union"' matches 2 frame(s), expected 2..∞ [claim: UNION SELECT in the body]
- PASS 'http.file_data contains "5f4dcc3b5aa765d61d8327deb882cf99"' matches 1 frame(s), expected 1..∞ [claim: the users table is dumped]
- PASS 'http' matches 52 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-post"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-post.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack-post.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real browser shows how it encodes the payloads, and the real DVWA and MariaDB give the error reply
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> attack-post`
- **Environment:** `MODE=attack-post`, `PCAP=attack-post`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-post.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py sqli attack-post` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-dvwa-sqli-generator:latest` | `sha256:c177b83cbbf1` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `28ba7dd43d48582d…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `a733c9a29bfb5f3f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`attack-post.generator.log`](attack-post.generator.log)):

```text
done sqli attack-post
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-post` with the copy as `<lab-dir>`. It regenerates `out/attack-post.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
