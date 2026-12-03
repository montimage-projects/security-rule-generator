# attack-post.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:33:53Z; regenerate with: cyberlab doc <lab> attack-post.pcap -->

POST form submit: 41 POST /login.php username=admin&password=<guess>&Login=Login&user_token=… (40 wrong, 1 right); rule 1094002 (>=10 login POSTs with password= in 120 s by_src) fires.

| | |
|---|---|
| Mission | Traces of password guessing against the real DVWA (Brute Force module over GET, login.php over POST, and a slow variant) and of one ordinary user logging in with typos, for Suricata rules 1094001-1094003 |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `dvwa-bruteforce` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:32:55Z |
| Frames | 673 (ether, pcap) |
| Duration | 19.047004 seconds (first packet 2026-12-03 10:32:20.723297 UTC) |
| Size | 361439 bytes |
| SHA-256 | `171949b71c6d00bf6c75cfc0bebb531cc855f06eb813f3b2223833b2aa00ff0e` |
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
  n0 -- "426 frames" --> n1
  n1 -- "247 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `92:86:8d:89:3b:ff` | `generator` (built from `generator-image/`) | 426 | 247 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `46:89:89:37:ce:88` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 247 | 426 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing (https://attack.mitre.org/techniques/T1110/001/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (https://capec.mitre.org/data/definitions/49.html, fetched 2026-12-03) |
| Other | — | CVE: none — password guessing exploits no vulnerability |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-49 execution flow (try passwords from a common list for one known account) → Selenium types each guess into DVWA's own form and clicks Login, at the browser's natural pace (attack) or one guess every 5 s (attack-slow); the last guess of attack and attack-post is the right one

## What it contains

- **Protocol:** HTTP over TCP 80 (cleartext)
- **Made for:** suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094001, 1094002, 1094003; suricata.sh probe http
- **Mission scope:** password guessing against the DVWA login forms over cleartext HTTP, by a Selenium-driven browser, for Suricata rules
- **Requested:** 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-slow.pcap, attack-post.pcap, benign.pcap

### Exchange

30 of 673 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 38262 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.006 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.283 s TCP 38264 → 80 [SYN]
  p0->>p1: [14] 0.285 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [16] 0.288 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [18] 0.289 s TCP 38268 → 80 [SYN]
  p0->>p1: [21] 0.298 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.298 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.298 s TCP 38282 → 80 [SYN]
  p0->>p1: [26] 0.298 s TCP 38290 → 80 [SYN]
  p0->>p1: [29] 0.298 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.298 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [33] 0.298 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [35] 0.299 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [37] 0.299 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [38] 0.299 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.299 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.300 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.316 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.316 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.408 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.422 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.423 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.424 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.456 s HTTP GET /logout.php HTTP/1.1
  p1-->>p0: [53] 1.457 s HTTP HTTP/1.1 302 Found
  p0->>p1: [54] 1.459 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [55] 1.462 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [56] 1.470 s HTTP GET /dvwa/css/login.css HTTP/1.1
  Note over p0,p1: 643 more frame(s) not drawn, 230 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [51, 27, 31, 35, 35, 41, 37, 29, 36, 34, 36, 36, 34, 28, 36, 34, 36, 35, 36, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 434
  "TCP" : 239
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:673 bytes:350647
  ip                                     frames:673 bytes:350647
    tcp                                  frames:673 bytes:350647
      http                               frames:434 bytes:327505
        data-text-lines                  frames:128 bytes:148550
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:42 bytes:33750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               247 202 kB        426 147 kB        673 350 kB        0.000000000        19.0470
```

Packets (first 40 of 673) (`tshark -n -r attack-post.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 38262 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810986121 TSecr=0 WS=128
    2   0.000010   172.22.0.1 → 172.22.0.2   TCP 74 80 → 38262 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127322760 TSecr=2810986121 WS=128
    3   0.000019   172.22.0.2 → 172.22.0.1   TCP 66 38262 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810986121 TSecr=4127322760
    4   0.000037   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000044   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38262 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127322760 TSecr=2810986121
    6   0.006058   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.006090   172.22.0.2 → 172.22.0.1   TCP 66 38262 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2810986127 TSecr=4127322766
    8   0.006178   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38262 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127322767 TSecr=2810986127
    9   0.006522   172.22.0.2 → 172.22.0.1   TCP 66 38262 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2810986128 TSecr=4127322767
   10   0.006537   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38262 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127322767 TSecr=2810986128
   11   0.282662   172.22.0.2 → 172.22.0.1   TCP 74 38264 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810986404 TSecr=0 WS=128
   12   0.282684   172.22.0.1 → 172.22.0.2   TCP 74 80 → 38264 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127323043 TSecr=2810986404 WS=128
   13   0.282702   172.22.0.2 → 172.22.0.1   TCP 66 38264 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810986404 TSecr=4127323043
   14   0.285389   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.285424   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38264 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127323046 TSecr=2810986407
   16   0.287878   172.22.0.1 → 172.22.0.2   HTTP 2209 HTTP/1.1 200 OK  (text/html)
   17   0.287926   172.22.0.2 → 172.22.0.1   TCP 66 38264 → 80 [ACK] Seq=439 Ack=2144 Win=68480 Len=0 TSval=2810986409 TSecr=4127323048
   18   0.289136   172.22.0.2 → 172.22.0.1   TCP 74 38268 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810986410 TSecr=0 WS=128
   19   0.289161   172.22.0.1 → 172.22.0.2   TCP 74 80 → 38268 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127323050 TSecr=2810986410 WS=128
   20   0.289182   172.22.0.2 → 172.22.0.1   TCP 66 38268 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810986411 TSecr=4127323050
   21   0.297503   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.297771   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.297824   172.22.0.2 → 172.22.0.1   TCP 74 38282 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810986419 TSecr=0 WS=128
   24   0.297836   172.22.0.1 → 172.22.0.2   TCP 74 80 → 38282 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127323058 TSecr=2810986419 WS=128
   25   0.297846   172.22.0.2 → 172.22.0.1   TCP 66 38282 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810986419 TSecr=4127323058
   26   0.297980   172.22.0.2 → 172.22.0.1   TCP 74 38290 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810986419 TSecr=0 WS=128
   27   0.297985   172.22.0.1 → 172.22.0.2   TCP 74 80 → 38290 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127323058 TSecr=2810986419 WS=128
   28   0.297991   172.22.0.2 → 172.22.0.1   TCP 66 38290 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810986419 TSecr=4127323058
   29   0.298126   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.298136   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38268 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127323059 TSecr=2810986419
   31   0.298442   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.298451   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38282 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127323059 TSecr=2810986420
   33   0.298482   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   34   0.298486   172.22.0.1 → 172.22.0.2   TCP 66 80 → 38290 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127323059 TSecr=2810986420
   35   0.298532   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   36   0.298545   172.22.0.2 → 172.22.0.1   TCP 66 38268 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2810986420 TSecr=4127323059
   37   0.298765   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   38   0.298771   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   39   0.298791   172.22.0.2 → 172.22.0.1   TCP 66 38290 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2810986420 TSecr=4127323059
   40   0.298791   172.22.0.2 → 172.22.0.1   TCP 66 38282 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2810986420 TSecr=4127323059
… 633 more
```

</details>

## Mechanism: DVWA login brute force (password guessing)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium that fills DVWA's login forms with passwords from a common-password list; the victim is the `victim` service, the real DVWA 1.10 web app (Apache, MariaDB). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium/Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /setup.php, create DB, log in as admin
  loop 40 wrong guesses + 1 right (GET Brute Force module, or POST login.php)
    A->>V: username=admin&password=<guess>
    V-->>A: "Username and/or password incorrect." (or "Login failed")
  end
  A->>V: the last guess is the right password
  V-->>A: "Welcome to the password protected area"
```

How it works: each guess is one HTTP request carrying `password=`; a password-list driver sends one request per guess, far faster and more often than a person. What a detector keys on: the rate of `password=` requests from one source (rules 1094001 GET, 1094002 POST), and the rate of DVWA failure replies to one client (rule 1094003). A person logs in once or twice.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as DVWA
  loop 41 POST /login.php username=admin&password=<guess>&user_token=...
    A->>V: guess (with the CSRF token taken from the form)
    V-->>A: redirect to login.php, "Login failed" (40x) / index (1x)
  end
```
41 POST login guesses, each carrying the `user_token` the browser read from the form; rule 1094002 fires.

### References

- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique the Web Attack - Brute Force capture is labelled with
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && http.request.uri contains \"login.php\" && urlencoded-form.key == \"password\"", "min": 41, "claim": "41 password guesses over POST login.php"},
  {"filter": "http.request.method == \"POST\" && http.request.uri contains \"login.php\" && urlencoded-form.key == \"password\"", "window": 120, "min": 10, "claim": "rule 1094002: at least 10 login POSTs in 120 s"},
  {"filter": "urlencoded-form.key == \"user_token\"", "min": 41, "claim": "each POST carries the CSRF token the browser took from the form"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 673 frames (1..20000)
- PASS 'http.request.method == "POST" && http.request.uri contains "login.php" && urlencoded-form.key == "password"' matches 41 frame(s), expected 41..∞ [claim: 41 password guesses over POST login.php]
- PASS 'http.request.method == "POST" && http.request.uri contains "login.php" && urlencoded-form.key == "password"' matches 41 frame(s), at most 41 in any 120 s window, expected 10..∞ in 120 s [claim: rule 1094002: at least 10 login POSTs in 120 s]
- PASS 'urlencoded-form.key == "user_token"' matches 42 frame(s), expected 41..∞ [claim: each POST carries the CSRF token the browser took from the form]
- PASS 'http' matches 434 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the rules count requests and replies in a time window, so the trace needs real request pacing from a real browser and real DVWA replies
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> attack-post`
- **Environment:** `MODE=attack-post`, `PCAP=attack-post`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-post.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py bruteforce attack-post` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-dvwa-bruteforce-generator:latest` | `sha256:81d352283cb3` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `7c8bfae2b1752700…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `ab48ae1283ca3412…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`attack-post.generator.log`](attack-post.generator.log)):

```text
done bruteforce attack-post
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-bruteforce`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-post` with the copy as `<lab-dir>`. It regenerates `out/attack-post.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
