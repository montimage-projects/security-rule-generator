# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:33:53Z; regenerate with: cyberlab doc <lab> benign.pcap -->

One user: 2 login typos then the right password, browsing, one wrong and one right try on the Brute Force page, a password change; rules 1094001-1094003 stay silent.

| | |
|---|---|
| Mission | Traces of password guessing against the real DVWA (Brute Force module over GET, login.php over POST, and a slow variant) and of one ordinary user logging in with typos, for Suricata rules 1094001-1094003 |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `dvwa-bruteforce` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:33:37Z |
| Frames | 137 (ether, pcap) |
| Duration | 18.565713 seconds (first packet 2026-12-03 10:33:03.943230 UTC) |
| Size | 89562 bytes |
| SHA-256 | `f44c299bd2e724d8fa0181f83b4e84a36578f237f10a56f263f5a5ed994be435` |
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
  n0 -- "83 frames" --> n1
  n1 -- "54 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `ee:9a:7b:df:c1:d8` | `generator` (built from `generator-image/`) | 83 | 54 | Docker, while the lab ran |
| Server | `172.22.0.1` | `b6:18:45:ff:5d:bb` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 54 | 83 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 137 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 44186 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.004 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.244 s TCP 44196 → 80 [SYN]
  p0->>p1: [14] 0.247 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [16] 0.250 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [18] 0.254 s TCP 44202 → 80 [SYN]
  p0->>p1: [21] 0.260 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p0->>p1: [22] 0.260 s TCP 44204 → 80 [SYN]
  p1-->>p0: [25] 0.260 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [26] 0.260 s TCP 44210 → 80 [SYN]
  p0->>p1: [29] 0.261 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.261 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [33] 0.261 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [35] 0.261 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [37] 0.261 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [39] 0.261 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.263 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.263 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.286 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.286 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.361 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.383 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.384 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.385 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.412 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.415 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.421 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [55] 1.422 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [56] 1.422 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  Note over p0,p1: 107 more frame(s) not drawn, 66 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [51, 16, 0, 9, 0, 17, 2, 8, 3, 3, 1, 2, 3, 0, 0, 6, 0, 0, 16]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 73
  "HTTP" : 64
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:137 bytes:87346
  ip                                     frames:137 bytes:87346
    tcp                                  frames:137 bytes:87346
      http                               frames:64 bytes:75192
        data-text-lines                  frames:20 bytes:39015
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:4 bytes:3210
        image-jfif                       frames:1 bytes:3895
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                54 65 kB          83 21 kB         137 87 kB         0.000000000        18.5657
```

Packets (first 40 of 137) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 44186 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811029341 TSecr=0 WS=128
    2   0.000011   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44186 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127365980 TSecr=2811029341 WS=128
    3   0.000020   172.22.0.2 → 172.22.0.1   TCP 66 44186 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811029341 TSecr=4127365980
    4   0.000040   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000047   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44186 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127365980 TSecr=2811029341
    6   0.003870   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.003890   172.22.0.2 → 172.22.0.1   TCP 66 44186 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2811029345 TSecr=4127365984
    8   0.003945   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44186 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127365984 TSecr=2811029345
    9   0.004159   172.22.0.2 → 172.22.0.1   TCP 66 44186 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2811029345 TSecr=4127365984
   10   0.004170   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44186 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127365984 TSecr=2811029345
   11   0.243568   172.22.0.2 → 172.22.0.1   TCP 74 44196 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811029585 TSecr=0 WS=128
   12   0.243592   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44196 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127366224 TSecr=2811029585 WS=128
   13   0.243610   172.22.0.2 → 172.22.0.1   TCP 66 44196 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811029585 TSecr=4127366224
   14   0.247496   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.247535   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44196 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127366228 TSecr=2811029589
   16   0.249936   172.22.0.1 → 172.22.0.2   HTTP 2210 HTTP/1.1 200 OK  (text/html)
   17   0.249973   172.22.0.2 → 172.22.0.1   TCP 66 44196 → 80 [ACK] Seq=439 Ack=2145 Win=68480 Len=0 TSval=2811029591 TSecr=4127366230
   18   0.254325   172.22.0.2 → 172.22.0.1   TCP 74 44202 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811029596 TSecr=0 WS=128
   19   0.254350   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44202 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127366235 TSecr=2811029596 WS=128
   20   0.254370   172.22.0.2 → 172.22.0.1   TCP 66 44202 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811029596 TSecr=4127366235
   21   0.259962   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.260321   172.22.0.2 → 172.22.0.1   TCP 74 44204 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811029602 TSecr=0 WS=128
   23   0.260334   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44204 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127366241 TSecr=2811029602 WS=128
   24   0.260345   172.22.0.2 → 172.22.0.1   TCP 66 44204 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811029602 TSecr=4127366241
   25   0.260396   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   26   0.260483   172.22.0.2 → 172.22.0.1   TCP 74 44210 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2811029602 TSecr=0 WS=128
   27   0.260489   172.22.0.1 → 172.22.0.2   TCP 74 80 → 44210 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127366241 TSecr=2811029602 WS=128
   28   0.260495   172.22.0.2 → 172.22.0.1   TCP 66 44210 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2811029602 TSecr=4127366241
   29   0.260636   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.260647   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44202 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127366241 TSecr=2811029602
   31   0.260969   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.260982   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44204 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127366241 TSecr=2811029602
   33   0.261021   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   34   0.261026   172.22.0.1 → 172.22.0.2   TCP 66 80 → 44210 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127366241 TSecr=2811029602
   35   0.261204   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   36   0.261230   172.22.0.2 → 172.22.0.1   TCP 66 44202 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2811029603 TSecr=4127366242
   37   0.261301   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   38   0.261326   172.22.0.2 → 172.22.0.1   TCP 66 44204 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2811029603 TSecr=4127366242
   39   0.261351   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.261375   172.22.0.2 → 172.22.0.1   TCP 66 44210 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2811029603 TSecr=4127366242
… 97 more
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
  participant U as User (Chromium)
  participant V as DVWA
  U->>V: 2 login typos, then the right password
  U->>V: browse pages, one wrong + one right Brute Force try, change password
```
One ordinary user: a couple of typos then success, browsing, a password change; rules 1094001-1094003 stay silent (under threshold).

### References

- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique the Web Attack - Brute Force capture is labelled with
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=admin&password=\"", "min": 2, "max": 2, "claim": "one wrong and one right try on the Brute Force page"},
  {"filter": "http.request.method == \"POST\" && http.request.uri contains \"login.php\" && urlencoded-form.key == \"password\"", "min": 3, "max": 3, "claim": "2 typos then the right password"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\"", "max": 1, "claim": "one failure reply only"},
  {"filter": "http.request.uri contains \"/vulnerabilities/csrf/?password_new=\"", "min": 1, "claim": "password change"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 137 frames (1..20000)
- PASS 'http' matches 64 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username=admin&password="' matches 2 frame(s), expected 2..2 [claim: one wrong and one right try on the Brute Force page]
- PASS 'http.request.method == "POST" && http.request.uri contains "login.php" && urlencoded-form.key == "password"' matches 3 frame(s), expected 3..3 [claim: 2 typos then the right password]
- PASS 'http.file_data contains "Username and/or password incorrect."' matches 1 frame(s), expected 0..1 [claim: one failure reply only]
- PASS 'http.request.uri contains "/vulnerabilities/csrf/?password_new="' matches 1 frame(s), expected 1..∞ [claim: password change]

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

- **Generator:** lab — the rules count requests and replies in a time window, so the trace needs real request pacing from a real browser and real DVWA replies
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py bruteforce benign` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| `cyberlab-dvwa-bruteforce-generator:latest` | `sha256:fea623467a0c` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `7c8bfae2b1752700…` | same |
| [`dvwa_driver.py`](../dvwa_driver.py) | `ab48ae1283ca3412…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e9b6e2c78e6e9840…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done bruteforce benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-bruteforce`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
