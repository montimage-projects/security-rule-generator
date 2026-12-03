# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:33:53Z; regenerate with: cyberlab doc <lab> attack.pcap -->

GET form submit: DVWA setup and one admin login, then 41 GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login (40 wrong, 1 right) at browser pace; rules 1094001 (>=10 password= GETs in 120 s by_src) and 1094003 (>=10 "Username and/or password incorrect." replies in 300 s by_dst) fire.

| | |
|---|---|
| Mission | Traces of password guessing against the real DVWA (Brute Force module over GET, login.php over POST, and a slow variant) and of one ordinary user logging in with typos, for Suricata rules 1094001-1094003 |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `dvwa-bruteforce` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:29:09Z |
| Frames | 338 (ether, pcap) |
| Duration | 22.952655 seconds (first packet 2026-12-03 10:28:31.418063 UTC) |
| Size | 267006 bytes |
| SHA-256 | `9c226872bcb8d5f25a9381661414d5f18ee59b41d2c15bc785da1bc9a3821d0a` |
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
  n0 -- "217 frames" --> n1
  n1 -- "121 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `5e:c4:58:b9:3b:e0` | `generator` (built from `generator-image/`) | 217 | 121 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `96:ca:cc:22:01:81` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 121 | 217 | Docker, while the lab ran |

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

30 of 338 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 42488 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.014 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.308 s TCP 42500 → 80 [SYN]
  p0->>p1: [14] 0.312 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [16] 0.313 s TCP 42502 → 80 [SYN]
  p1-->>p0: [19] 0.314 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [21] 0.326 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [22] 0.326 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [23] 0.326 s TCP 42508 → 80 [SYN]
  p0->>p1: [26] 0.327 s TCP 42514 → 80 [SYN]
  p0->>p1: [29] 0.327 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [31] 0.328 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p1-->>p0: [32] 0.328 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [35] 0.328 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [37] 0.328 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [39] 0.328 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [41] 0.330 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [42] 0.330 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 0.351 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [44] 0.351 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [47] 0.439 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [48] 0.461 s HTTP HTTP/1.1 302 Found
  p0->>p1: [49] 0.463 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [50] 0.464 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 1.501 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [53] 1.504 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [54] 1.512 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [55] 1.512 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [56] 1.512 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  Note over p0,p1: 308 more frame(s) not drawn, 133 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22"]
  y-axis "frames"
  bar [51, 16, 6, 15, 12, 18, 19, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 15, 12, 12, 18]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 198
  "TCP" : 140
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:338 bytes:261574
  ip                                     frames:338 bytes:261574
    tcp                                  frames:338 bytes:261574
      http                               frames:198 bytes:244998
        data-text-lines                  frames:90 bytes:168456
        media                            frames:3 bytes:3345
        png                              frames:3 bytes:8412
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:2 bytes:1601
        image-jfif                       frames:1 bytes:3895
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               121 193 kB        217 67 kB         338 261 kB        0.000000000        22.9527
```

Packets (first 40 of 338) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 42488 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810756816 TSecr=0 WS=128
    2   0.000064   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42488 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127093455 TSecr=2810756816 WS=128
    3   0.000107   172.22.0.2 → 172.22.0.1   TCP 66 42488 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810756816 TSecr=4127093455
    4   0.000209   172.22.0.2 → 172.22.0.1   HTTP 185 GET /login.php HTTP/1.1 
    5   0.000247   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42488 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4127093455 TSecr=2810756816
    6   0.014002   172.22.0.1 → 172.22.0.2   HTTP 2022 HTTP/1.1 200 OK  (text/html)
    7   0.014090   172.22.0.2 → 172.22.0.1   TCP 66 42488 → 80 [ACK] Seq=120 Ack=1957 Win=68096 Len=0 TSval=2810756830 TSecr=4127093469
    8   0.014273   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42488 [FIN, ACK] Seq=1957 Ack=120 Win=65152 Len=0 TSval=4127093469 TSecr=2810756830
    9   0.014835   172.22.0.2 → 172.22.0.1   TCP 66 42488 → 80 [FIN, ACK] Seq=120 Ack=1958 Win=68096 Len=0 TSval=2810756831 TSecr=4127093469
   10   0.014861   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42488 [ACK] Seq=1958 Ack=121 Win=65152 Len=0 TSval=4127093470 TSecr=2810756831
   11   0.308222   172.22.0.2 → 172.22.0.1   TCP 74 42500 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810757124 TSecr=0 WS=128
   12   0.308244   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42500 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127093763 TSecr=2810757124 WS=128
   13   0.308263   172.22.0.2 → 172.22.0.1   TCP 66 42500 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810757124 TSecr=4127093763
   14   0.312423   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   15   0.312458   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42500 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4127093768 TSecr=2810757129
   16   0.312995   172.22.0.2 → 172.22.0.1   TCP 74 42502 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810757129 TSecr=0 WS=128
   17   0.313014   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42502 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127093768 TSecr=2810757129 WS=128
   18   0.313031   172.22.0.2 → 172.22.0.1   TCP 66 42502 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810757129 TSecr=4127093768
   19   0.313964   172.22.0.1 → 172.22.0.2   HTTP 2208 HTTP/1.1 200 OK  (text/html)
   20   0.313982   172.22.0.2 → 172.22.0.1   TCP 66 42500 → 80 [ACK] Seq=439 Ack=2143 Win=68480 Len=0 TSval=2810757130 TSecr=4127093769
   21   0.325879   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   22   0.326198   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   23   0.326493   172.22.0.2 → 172.22.0.1   TCP 74 42508 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810757143 TSecr=0 WS=128
   24   0.326514   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42508 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127093782 TSecr=2810757143 WS=128
   25   0.326532   172.22.0.2 → 172.22.0.1   TCP 66 42508 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810757143 TSecr=4127093782
   26   0.326829   172.22.0.2 → 172.22.0.1   TCP 74 42514 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810757143 TSecr=0 WS=128
   27   0.326842   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42514 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4127093782 TSecr=2810757143 WS=128
   28   0.326857   172.22.0.2 → 172.22.0.1   TCP 66 42514 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810757143 TSecr=4127093782
   29   0.327080   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   30   0.327100   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42502 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4127093782 TSecr=2810757143
   31   0.327676   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   32   0.327688   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   33   0.327700   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42508 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4127093783 TSecr=2810757144
   34   0.327707   172.22.0.2 → 172.22.0.1   TCP 66 42502 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2810757144 TSecr=4127093783
   35   0.327915   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   36   0.327928   172.22.0.2 → 172.22.0.1   TCP 66 42508 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2810757144 TSecr=4127093783
   37   0.328038   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   38   0.328060   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42514 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4127093783 TSecr=2810757144
   39   0.328206   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   40   0.328215   172.22.0.2 → 172.22.0.1   TCP 66 42514 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2810757144 TSecr=4127093783
… 298 more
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
  loop 41 GET /vulnerabilities/brute/?username=admin&password=<guess>&Login=Login
    A->>V: guess
    V-->>A: incorrect (40x) / Welcome (1x)
  end
```
41 GET guesses on the Brute Force module at browser pace; rules 1094001 and 1094003 fire.

### References

- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique the Web Attack - Brute Force capture is labelled with
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern
- [DVWA](https://github.com/digininja/DVWA) — the victim web application

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=admin&password=\"", "min": 41, "claim": "41 password guesses over GET"},
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=admin&password=\"", "window": 120, "min": 10, "claim": "rule 1094001: at least 10 guesses in 120 s"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\"", "min": 40, "claim": "40 failure replies from DVWA"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\"", "window": 300, "min": 10, "claim": "rule 1094003: at least 10 failure replies in 300 s"},
  {"filter": "http.file_data contains \"Welcome to the password protected area\"", "min": 1, "claim": "the last guess succeeds"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 338 frames (1..20000)
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username=admin&password="' matches 41 frame(s), expected 41..∞ [claim: 41 password guesses over GET]
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username=admin&password="' matches 41 frame(s), at most 41 in any 120 s window, expected 10..∞ in 120 s [claim: rule 1094001: at least 10 guesses in 120 s]
- PASS 'http.file_data contains "Username and/or password incorrect."' matches 40 frame(s), expected 40..∞ [claim: 40 failure replies from DVWA]
- PASS 'http.file_data contains "Username and/or password incorrect."' matches 40 frame(s), at most 40 in any 300 s window, expected 10..∞ in 300 s [claim: rule 1094003: at least 10 failure replies in 300 s]
- PASS 'http.file_data contains "Welcome to the password protected area"' matches 1 frame(s), expected 1..∞ [claim: the last guess succeeds]
- PASS 'http' matches 198 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the rules count requests and replies in a time window, so the trace needs real request pacing from a real browser and real DVWA replies
- **Server/client:** victim vulnerables/web-dvwa@sha256:dae203fe… (DVWA 1.10 *Development*, Apache 2.4.25, MariaDB, Debian 9; security level low unless the trace says medium); generator built from ./generator-image (python:3.12-slim@sha256:5e2bdb1b…, Debian chromium + chromium-driver, selenium 4.27.1): a real headless Chromium filling and submitting DVWA's forms
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/dvwa_driver.py bruteforce attack` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-dvwa-bruteforce-generator:latest` | `sha256:bd54ed943522` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done bruteforce attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dvwa-bruteforce`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
