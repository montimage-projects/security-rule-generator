# attack-stored.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:01Z; regenerate with: cyberlab doc <lab> attack-stored.pcap -->

POST form: 5 guestbook messages with script markup; rule 1094011 (XSS markup in the decoded form body) fires.

| | |
|---|---|
| Mission | Traces of cross-site scripting payloads sent to the real DVWA by a Selenium-driven browser (reflected, stored, DOM) and of ordinary use of the same pages, for Suricata rules 1094010-1094012 |
| Standards | [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592](https://capec.mitre.org/data/definitions/592.html), [CAPEC-588](https://capec.mitre.org/data/definitions/588.html) |
| Lab | `dvwa-xss` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:20:12Z |
| Frames | 131 (ether, pcap) |
| Duration | 9.088018 seconds (first packet 2026-12-03 10:19:47.654136 UTC) |
| Size | 82015 bytes |
| SHA-256 | `3a801942eea8e1c8b37ff157f840982ef79916d5485f46746d730c0eff665fa2` |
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
  n0 -- "79 frames" --> n1
  n1 -- "52 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `62:d4:99:6d:8f:47` | `generator` (built from `generator-image/`) | 79 | 52 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ca:f7:0b:05:65:b2` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 52 | 79 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 131 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 44900 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.004 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.263 s TCP 44904 → 80 [SYN]
  p0->>p1: [14] 0.267 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [16] 0.268 s TCP 44914 → 80 [SYN]
  p1-->>p0: [19] 0.269 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.278 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.279 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.279 s TCP 44928 → 80 [SYN]
  p0->>p1: [26] 0.279 s TCP 44940 → 80 [SYN]
  p0->>p1: [29] 0.279 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.280 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [33] 0.280 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [35] 0.280 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [37] 0.280 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [39] 0.280 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.281 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.281 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.303 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.303 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.408 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.423 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.425 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.426 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.456 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.458 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.462 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [55] 1.462 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [56] 1.463 s TCP HTTP/1.1 200 OK
  Note over p0,p1: 101 more frame(s) not drawn, 64 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9"]
  y-axis "frames"
  bar [51, 0, 9, 7, 0, 9, 0, 3, 3, 0, 12, 0, 7, 12, 0, 6, 6, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 71
  "HTTP" : 60
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:131 bytes:79895
  ip                                     frames:131 bytes:79895
    tcp                                  frames:131 bytes:79895
      http                               frames:60 bytes:67873
        data-text-lines                  frames:22 bytes:37725
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:7 bytes:5779
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                52 59 kB          79 20 kB         131 79 kB         0.000000000         9.0880
```

Packets (first 40 of 131) (`tshark -n -r attack-stored.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 44900 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810233052 TSecr=0 WS=128
    2   0.000010   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44900 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126569691 TSecr=2810233052 WS=128
    3   0.000018   172.22.0.2 → 172.22.0.1   TCP 66 44900 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810233052 TSecr=4126569691
    4   0.000036   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000044   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44900 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4126569691 TSecr=2810233052
    6   0.003933   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.003958   172.22.0.2 → 172.22.0.1   TCP 66 44900 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2810233056 TSecr=4126569695
    8   0.004026   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44900 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4126569695 TSecr=2810233056
    9   0.004314   172.22.0.2 → 172.22.0.1   TCP 66 44900 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2810233057 TSecr=4126569695
   10   0.004326   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44900 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4126569696 TSecr=2810233057
   11   0.262894   172.22.0.2 → 172.22.0.1   TCP 74 44904 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810233315 TSecr=0 WS=128
   12   0.262916   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44904 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126569954 TSecr=2810233315 WS=128
   13   0.262934   172.22.0.2 → 172.22.0.1   TCP 66 44904 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810233315 TSecr=4126569954
   14   0.266822   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.266859   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44904 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4126569958 TSecr=2810233319
   16   0.267975   172.22.0.2 → 172.22.0.1   TCP 74 44914 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810233320 TSecr=0 WS=128
   17   0.267999   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44914 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126569959 TSecr=2810233320 WS=128
   18   0.268019   172.22.0.2 → 172.22.0.1   TCP 66 44914 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810233320 TSecr=4126569959
   19   0.269272   172.22.0.1 → 172.22.0.2   HTTP 2209 HTTP/1.1 200 OK  (text/html)
   20   0.269305   172.22.0.2 → 172.22.0.1   TCP 66 44904 → 80 [ACK] Seq=439 Ack=2144 Win=68480 Len=0 TSval=2810233322 TSecr=4126569960
   21   0.278475   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.278745   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.278825   172.22.0.2 → 172.22.0.1   TCP 74 44928 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810233331 TSecr=0 WS=128
   24   0.278840   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44928 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126569970 TSecr=2810233331 WS=128
   25   0.278851   172.22.0.2 → 172.22.0.1   TCP 66 44928 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810233331 TSecr=4126569970
   26   0.279017   172.22.0.2 → 172.22.0.1   TCP 74 44940 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810233331 TSecr=0 WS=128
   27   0.279024   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44940 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126569970 TSecr=2810233331 WS=128
   28   0.279031   172.22.0.2 → 172.22.0.1   TCP 66 44940 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810233331 TSecr=4126569970
   29   0.279171   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.279182   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44914 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4126569970 TSecr=2810233331
   31   0.279523   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.279533   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44928 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4126569971 TSecr=2810233332
   33   0.279564   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   34   0.279568   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44940 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4126569971 TSecr=2810233332
   35   0.279580   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   36   0.279593   172.22.0.2 → 172.22.0.1   TCP 66 44914 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2810233332 TSecr=4126569971
   37   0.279757   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   38   0.279772   172.22.0.2 → 172.22.0.1   TCP 66 44940 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2810233332 TSecr=4126569971
   39   0.279822   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   40   0.279846   172.22.0.2 → 172.22.0.1   TCP 66 44928 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2810233332 TSecr=4126569971
… 91 more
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
  participant A as Attacker
  participant V as DVWA
  loop 5 guestbook posts
    A->>V: POST /vulnerabilities/xss_s/ txtName=..&mtxMessage=<payload>
  end
```
5 stored-XSS POSTs (message <= 50 chars, DVWA's maxlength); rule 1094011 fires.

### References

- [MITRE ATT&CK T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) — scripting executed in the browser
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591 Reflected XSS](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592 Stored XSS](https://capec.mitre.org/data/definitions/592.html), [CAPEC-588 DOM-Based XSS](https://capec.mitre.org/data/definitions/588.html)
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && urlencoded-form.key == \"mtxMessage\"", "min": 5, "claim": "5 guestbook posts"},
  {"filter": "http.request.method == \"POST\" && urlencoded-form.value contains \"<\"", "min": 5, "claim": "each message carries markup"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 131 frames (1..20000)
- PASS 'http.request.method == "POST" && urlencoded-form.key == "mtxMessage"' matches 5 frame(s), expected 5..∞ [claim: 5 guestbook posts]
- PASS 'http.request.method == "POST" && urlencoded-form.value contains "<"' matches 5 frame(s), expected 5..∞ [claim: each message carries markup]
- PASS 'http' matches 60 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-stored"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-stored.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-stored.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real browser shows how it encodes the payloads in the URI and body
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> attack-stored`
- **Environment:** `MODE=attack-stored`, `PCAP=attack-stored`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-stored.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py xss attack-stored` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-dvwa-xss-generator:latest` | `sha256:93617e8fcaec` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 1 lines of [`attack-stored.generator.log`](attack-stored.generator.log)):

```text
done xss attack-stored
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-xss`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-stored` with the copy as `<lab-dir>`. It regenerates `out/attack-stored.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
