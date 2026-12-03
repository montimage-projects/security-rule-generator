# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:01Z; regenerate with: cyberlab doc <lab> benign.pcap -->

6 ordinary names (one with an apostrophe, one with < and >, one with &), 3 guestbook messages mentioning javascript and onload= as words, 4 language choices; rules 1094010-1094012 stay silent.

| | |
|---|---|
| Mission | Traces of cross-site scripting payloads sent to the real DVWA by a Selenium-driven browser (reflected, stored, DOM) and of ordinary use of the same pages, for Suricata rules 1094010-1094012 |
| Standards | [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592](https://capec.mitre.org/data/definitions/592.html), [CAPEC-588](https://capec.mitre.org/data/definitions/588.html) |
| Lab | `dvwa-xss` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:21:24Z |
| Frames | 157 (ether, pcap) |
| Duration | 17.356874 seconds (first packet 2026-12-03 10:20:51.628290 UTC) |
| Size | 108510 bytes |
| SHA-256 | `dc5dc2d619aeab2ac8294c2abe9f5f54927077bdef8988b4fa71b5cc9dd6f79b` |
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
  n0 -- "97 frames" --> n1
  n1 -- "60 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `3e:26:0b:db:d8:fb` | `generator` (built from `generator-image/`) | 97 | 60 | Docker, while the lab ran |
| Server | `172.22.0.1` | `82:e6:8f:21:52:e6` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 60 | 97 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | Command and Scripting Interpreter: JavaScript (https://attack.mitre.org/techniques/T1059/007/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting (XSS) |
| Attack pattern (CAPEC) | [CAPEC-591](https://capec.mitre.org/data/definitions/591.html) | Reflected XSS |
| Attack pattern (CAPEC) | [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) | Stored XSS |
| Attack pattern (CAPEC) | [CAPEC-588](https://capec.mitre.org/data/definitions/588.html) | DOM-Based XSS (capec.mitre.org, fetched 2026-12-03) |
| Other | — | CVE: none — DVWA is deliberately vulnerable |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-591/592/588 execution flows (inject script markup into a parameter the page echoes) → Selenium types each payload into DVWA's name field (xss_r, GET), guestbook message (xss_s, POST, maxlength 50) or opens xss_d with it in the default parameter

## What it contains

- **Protocol:** HTTP over TCP 80 (cleartext)
- **Made for:** suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094010, 1094011, 1094012; suricata.sh probe http
- **Mission scope:** XSS payloads in HTTP requests to DVWA's xss_r, xss_s and xss_d pages, by a Selenium-driven browser, for Suricata rules
- **Requested:** 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-stored.pcap, attack-dom.pcap, benign.pcap

### Exchange

30 of 157 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 53808 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.006 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.318 s TCP 53824 → 80 [SYN]
  p0->>p1: [14] 0.323 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [16] 0.324 s TCP 53828 → 80 [SYN]
  p1-->>p0: [19] 0.325 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.339 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p0->>p1: [22] 0.339 s TCP 53844 → 80 [SYN]
  p1-->>p0: [25] 0.339 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [26] 0.339 s TCP 53854 → 80 [SYN]
  p0->>p1: [29] 0.340 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.340 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [33] 0.340 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [35] 0.340 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [37] 0.340 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [39] 0.340 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.341 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.342 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.359 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.359 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.451 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.473 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.474 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.475 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.443 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.445 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.449 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [55] 1.449 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [56] 1.449 s HTTP HTTP/1.1 200 OK  (text/css)
  Note over p0,p1: 127 more frame(s) not drawn, 74 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17"]
  y-axis "frames"
  bar [51, 16, 9, 6, 3, 7, 12, 11, 6, 6, 6, 3, 3, 3, 3, 3, 3, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 81
  "HTTP" : 76
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:157 bytes:105974
  ip                                     frames:157 bytes:105974
    tcp                                  frames:157 bytes:105974
      http                               frames:76 bytes:93292
        data-text-lines                  frames:30 bytes:58358
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:5 bytes:4069
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                60 79 kB          97 26 kB         157 105 kB        0.000000000        17.3569
```

Packets (first 40 of 157) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 53808 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810297026 TSecr=0 WS=128
    2   0.000011   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53808 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126633665 TSecr=2810297026 WS=128
    3   0.000018   172.22.0.2 → 172.22.0.1   TCP 66 53808 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810297026 TSecr=4126633665
    4   0.000037   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000044   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53808 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4126633665 TSecr=2810297026
    6   0.005510   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.005539   172.22.0.2 → 172.22.0.1   TCP 66 53808 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2810297032 TSecr=4126633671
    8   0.005608   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53808 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4126633671 TSecr=2810297032
    9   0.005853   172.22.0.2 → 172.22.0.1   TCP 66 53808 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2810297032 TSecr=4126633671
   10   0.005864   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53808 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4126633671 TSecr=2810297032
   11   0.318308   172.22.0.2 → 172.22.0.1   TCP 74 53824 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810297345 TSecr=0 WS=128
   12   0.318333   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53824 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126633984 TSecr=2810297345 WS=128
   13   0.318353   172.22.0.2 → 172.22.0.1   TCP 66 53824 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810297345 TSecr=4126633984
   14   0.322627   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.322664   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53824 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4126633988 TSecr=2810297349
   16   0.323920   172.22.0.2 → 172.22.0.1   TCP 74 53828 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810297350 TSecr=0 WS=128
   17   0.323943   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53828 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126633989 TSecr=2810297350 WS=128
   18   0.323963   172.22.0.2 → 172.22.0.1   TCP 66 53828 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810297350 TSecr=4126633989
   19   0.325277   172.22.0.1 → 172.22.0.2   HTTP 2206 HTTP/1.1 200 OK  (text/html)
   20   0.325312   172.22.0.2 → 172.22.0.1   TCP 66 53824 → 80 [ACK] Seq=439 Ack=2141 Win=68480 Len=0 TSval=2810297352 TSecr=4126633991
   21   0.338892   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.339244   172.22.0.2 → 172.22.0.1   TCP 74 53844 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810297366 TSecr=0 WS=128
   23   0.339256   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53844 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126634005 TSecr=2810297366 WS=128
   24   0.339268   172.22.0.2 → 172.22.0.1   TCP 66 53844 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810297366 TSecr=4126634005
   25   0.339301   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   26   0.339401   172.22.0.2 → 172.22.0.1   TCP 74 53854 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810297366 TSecr=0 WS=128
   27   0.339407   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53854 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126634005 TSecr=2810297366 WS=128
   28   0.339413   172.22.0.2 → 172.22.0.1   TCP 66 53854 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810297366 TSecr=4126634005
   29   0.339549   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.339559   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53828 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4126634005 TSecr=2810297366
   31   0.339857   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.339867   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53844 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4126634005 TSecr=2810297366
   33   0.339912   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   34   0.339919   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53854 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4126634005 TSecr=2810297366
   35   0.340124   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   36   0.340159   172.22.0.2 → 172.22.0.1   TCP 66 53828 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2810297367 TSecr=4126634005
   37   0.340182   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   38   0.340205   172.22.0.2 → 172.22.0.1   TCP 66 53844 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2810297367 TSecr=4126634006
   39   0.340242   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.340263   172.22.0.2 → 172.22.0.1   TCP 66 53854 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2810297367 TSecr=4126634006
… 117 more
```

</details>

## Mechanism: DVWA cross-site scripting (reflected, stored, DOM)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that types XSS payloads into DVWA's forms and URLs; the victim is the `victim` service, the real DVWA 1.10. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /vulnerabilities/xss_r/?name=<script>... (reflected)
  V-->>A: page echoes the markup back
  A->>V: POST /vulnerabilities/xss_s/ mtxMessage=<script>... (stored)
  A->>V: GET /vulnerabilities/xss_d/?default=<script>... (DOM)
```

How it works: the attacker injects HTML/JavaScript into a parameter the page echoes (reflected/DOM) or stores (stored); when rendered it runs in a visitor's browser. What a detector keys on: script markup — `<script`, event handlers (`onerror=`, `onload=`, `onmouseover=`), `javascript:` URLs, `<svg`/`<img` tags — in the request URI (rule 1094010) or the decoded form body (rule 1094011). Chrome encodes spaces in a GET form as `+`, which `http.uri` leaves in place.

### In this trace

```mermaid
sequenceDiagram
  participant U as User
  participant V as DVWA
  U->>V: ordinary names (apostrophe, < and >, &), guestbook messages, language choices
```
Ordinary names and guestbook text mentioning "javascript" and "onload" as words, 4 language choices; rules 1094010-1094011 stay silent.

### References

- [MITRE ATT&CK T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) — scripting executed in the browser
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591 Reflected XSS](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592 Stored XSS](https://capec.mitre.org/data/definitions/592.html), [CAPEC-588 DOM-Based XSS](https://capec.mitre.org/data/definitions/588.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/xss_r/?name=\"", "min": 6, "claim": "6 ordinary names"},
  {"filter": "http.request.method == \"POST\" && urlencoded-form.key == \"mtxMessage\"", "min": 3, "claim": "3 guestbook messages"},
  {"filter": "http.request.uri contains \"/vulnerabilities/xss_d/?default=\"", "min": 4, "claim": "4 language choices"},
  {"filter": "lower(http.request.uri) contains \"%3cscript\" || lower(http.request.uri) contains \"onerror\"", "max": 0, "claim": "no XSS markup"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 157 frames (1..20000)
- PASS 'http' matches 76 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/xss_r/?name="' matches 6 frame(s), expected 6..∞ [claim: 6 ordinary names]
- PASS 'http.request.method == "POST" && urlencoded-form.key == "mtxMessage"' matches 3 frame(s), expected 3..∞ [claim: 3 guestbook messages]
- PASS 'http.request.uri contains "/vulnerabilities/xss_d/?default="' matches 4 frame(s), expected 4..∞ [claim: 4 language choices]
- PASS 'lower(http.request.uri) contains "%3cscript" || lower(http.request.uri) contains "onerror"' matches 0 frame(s), expected 0..0 [claim: no XSS markup]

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

- **Generator:** lab — a real browser shows how it encodes the payloads in the URI and body
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py xss benign` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-dvwa-xss-generator:latest` | `sha256:cfac52b535d3` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `45f41cd612040985…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `a733c9a29bfb5f3f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done xss benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-xss`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
