# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:17Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Three people log in at typing pace (6-7 s between tries): the brute page with two typos then success, login.php with one typo, login.php with three typos; at most 10 password submissions in any 60 s and at most 4 failures in any 60 s.

| | |
|---|---|
| Mission | Produce password-guessing traces against DVWA driven by a real browser through Selenium (DVWA brute-force page by GET, DVWA login form by POST) and a benign trace of people logging in with typos |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html), [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) |
| Lab | `1093001.dvwa_brute_force` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:20:19Z |
| Frames | 293 (ether, pcap) |
| Duration | 95.378470 seconds (first packet 2026-12-03 09:18:27.617239 UTC) |
| Size | 144846 bytes |
| SHA-256 | `9497ea944a426e6c5c9f2ccbfc63521d96429c874ff4d015f778d4a65c53e7ba` |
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
  n0 -- "173 frames" --> n1
  n1 -- "120 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `b2:54:47:ed:54:cc` | `generator` (built from `generator-image/`) | 173 | 120 | Docker, while the lab ran |
| Server | `172.24.0.1` | `3a:9f:cf:2f:c1:14` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 120 | 173 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing (attack.mitre.org/techniques/T1110/001/, fetched 2026-12-03 with fetch_intel.py) |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing and |
| Attack pattern (CAPEC) | [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) | Brute Force (capec.mitre.org, fetched 2026-12-03 |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA sources fetched 2026-12-03 (login.php, vulnerabilities/brute/source/low.php) -> a Selenium 4 script drives headless Chromium the way a person would: loads the form, types user name and password, clicks Login, one guess about every 2 s, from a common-password list, the right password last

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093001, 1093002, 1093003, 1093004; snort.sh probe http_inspect
- **Mission scope:** HTTP password guessing against DVWA over cleartext HTTP (TCP 80), sent through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093001-1093004 (issue #90, CIC-IDS2017 "Web Attack - Brute Force", DVWA attacked with an in-house Selenium framework)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Web Attack - Brute Force -> attack.pcap, attack-login.pcap, benign.pcap

### Exchange

30 of 293 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 42766 → 80 [SYN]
  p0->>p1: [4] 0.012 s TCP 42776 → 80 [SYN]
  p0->>p1: [7] 0.019 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [9] 0.035 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.054 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.055 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.056 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.058 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.058 s TCP 80 → 42776 [PSH, ACK]
  p1-->>p0: [19] 0.058 s TCP 80 → 42776 [PSH, ACK]
  p1-->>p0: [21] 0.058 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [24] 0.099 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [25] 0.099 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [27] 0.126 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [28] 0.128 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.137 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.137 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.139 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [33] 0.139 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [34] 0.139 s TCP 42786 → 80 [SYN]
  p0->>p1: [37] 0.140 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p1-->>p0: [38] 0.140 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [40] 0.140 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [42] 0.141 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [44] 0.143 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [45] 0.143 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [48] 0.296 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [50] 0.372 s HTTP HTTP/1.1 302 Found
  p0->>p1: [52] 0.373 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [54] 0.374 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 263 more frame(s) not drawn, 166 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65", "70", "75", "80", "85", "90", "95"]
  y-axis "frames"
  bar [76, 20, 2, 12, 11, 6, 14, 16, 17, 2, 9, 14, 17, 2, 15, 17, 11, 6, 17, 9]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 185
  "HTTP" : 108
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:293 bytes:140134
  ip                                     frames:293 bytes:140134
    tcp                                  frames:293 bytes:140134
      http                               frames:108 bytes:118980
        data-text-lines                  frames:34 bytes:62897
        png                              frames:4 bytes:8075
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:9 bytes:7229
        image-jfif                       frames:2 bytes:7310
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1               120 99 kB         173 40 kB         293 140 kB        0.000000000        95.3785
```

Packets (first 40 of 293) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 42766 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240946213 TSecr=0 WS=128
    2   0.000028   172.24.0.1 → 172.24.0.2   TCP 74 80 → 42766 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181532669 TSecr=3240946213 WS=128
    3   0.000047   172.24.0.2 → 172.24.0.1   TCP 66 42766 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240946213 TSecr=181532669
    4   0.011781   172.24.0.2 → 172.24.0.1   TCP 74 42776 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240946225 TSecr=0 WS=128
    5   0.011810   172.24.0.1 → 172.24.0.2   TCP 74 80 → 42776 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181532681 TSecr=3240946225 WS=128
    6   0.011831   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240946225 TSecr=181532681
    7   0.018567   172.24.0.2 → 172.24.0.1   HTTP 504 GET /login.php HTTP/1.1 
    8   0.018609   172.24.0.1 → 172.24.0.2   TCP 66 80 → 42766 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=181532688 TSecr=3240946232
    9   0.035287   172.24.0.1 → 172.24.0.2   HTTP 1257 HTTP/1.1 200 OK  (text/html)
   10   0.035319   172.24.0.2 → 172.24.0.1   TCP 66 42766 → 80 [ACK] Seq=439 Ack=1192 Win=67072 Len=0 TSval=3240946249 TSecr=181532705
   11   0.054378   172.24.0.2 → 172.24.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.054794   172.24.0.1 → 172.24.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.055720   172.24.0.2 → 172.24.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.055760   172.24.0.1 → 172.24.0.2   TCP 66 80 → 42776 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=181532725 TSecr=3240946269
   15   0.057661   172.24.0.1 → 172.24.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.057715   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=3240946271 TSecr=181532727
   17   0.057725   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 42776 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=181532727 TSecr=3240946269 [TCP segment of a reassembled PDU]
   18   0.057736   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=3240946271 TSecr=181532727
   19   0.057742   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 42776 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=181532727 TSecr=3240946269 [TCP segment of a reassembled PDU]
   20   0.057748   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=3240946271 TSecr=181532727
   21   0.057752   172.24.0.1 → 172.24.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.057759   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=3240946271 TSecr=181532727
   23   0.096213   172.24.0.2 → 172.24.0.1   TCP 66 42766 → 80 [ACK] Seq=823 Ack=1933 Win=69888 Len=0 TSval=3240946310 TSecr=181532724
   24   0.098925   172.24.0.2 → 172.24.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   25   0.099227   172.24.0.1 → 172.24.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   26   0.099252   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=3240946313 TSecr=181532769
   27   0.125712   172.24.0.2 → 172.24.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   28   0.128038   172.24.0.1 → 172.24.0.2   HTTP 2065 HTTP/1.1 200 OK  (text/html)
   29   0.128094   172.24.0.2 → 172.24.0.1   TCP 66 42776 → 80 [ACK] Seq=1380 Ack=13081 Win=91776 Len=0 TSval=3240946341 TSecr=181532797
   30   0.136789   172.24.0.2 → 172.24.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.137294   172.24.0.1 → 172.24.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.138566   172.24.0.2 → 172.24.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   33   0.138985   172.24.0.1 → 172.24.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   34   0.139463   172.24.0.2 → 172.24.0.1   TCP 74 42786 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240946353 TSecr=0 WS=128
   35   0.139485   172.24.0.1 → 172.24.0.2   TCP 74 80 → 42786 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181532809 TSecr=3240946353 WS=128
   36   0.139503   172.24.0.2 → 172.24.0.1   TCP 66 42786 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240946353 TSecr=181532809
   37   0.139944   172.24.0.2 → 172.24.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   38   0.140150   172.24.0.1 → 172.24.0.2   HTTP 5396 HTTP/1.1 200 OK  (PNG)
   39   0.140192   172.24.0.2 → 172.24.0.1   TCP 66 42766 → 80 [ACK] Seq=1265 Ack=7263 Win=80640 Len=0 TSval=3240946353 TSecr=181532809
   40   0.140229   172.24.0.2 → 172.24.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1
… 253 more
```

</details>

## Mechanism: Password guessing against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80 (Apache, PHP, MySQL), security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  loop one guess about every 2 s
    A->>V: submit user name and a guessed password
    V-->>A: failure message (or welcome)
  end
```

DVWA has two password forms. The Brute Force module sends the form by GET (username, password, Login=Login in the query) and answers "Username and/or password incorrect." on a miss. The login page sends a POST with username, password, Login and a CSRF user_token and, on a miss, redirects back to login.php, which shows "Login failed". A guessing tool submits one form after another far faster than a person retrying a typo. A detector counts password submissions (or failure messages) per client in a time window.

### In this trace

```mermaid
sequenceDiagram
  participant C as People (Selenium)
  participant V as DVWA
  C->>V: brute page, 2 typos then the right password, 7 s apart
  C->>V: login.php as pablo, 1 typo then success
  C->>V: login.php as gordonb, 3 typos then success
```

### References

- [DVWA login.php](https://github.com/digininja/DVWA/blob/master/login.php) - POST form with user_token, "Login failed"
- [DVWA brute low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/brute/source/low.php) - GET form, "Username and/or password incorrect."
- [MITRE ATT&CK T1110.001](https://attack.mitre.org/techniques/T1110/001/) - Brute Force: Password Guessing
- [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) - Password Brute Forcing
- [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) - Brute Force

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=\"", "min": 3, "max": 5, "claim": "brute page used by a person"},
  {"filter": "http.request.method == \"POST\" && http.request.uri == \"/login.php\" && urlencoded-form.key == \"password\"", "min": 7, "max": 9, "claim": "login form used by people (setup login + 6 tries + logins)"},
  {"filter": "http.request.uri contains \"password=\" || (http.request.method == \"POST\" && http.request.uri == \"/login.php\")", "window": 60, "max": 10, "claim": "under the 10-in-60 s thresholds"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\" || http.file_data contains \"Login failed\"", "min": 3, "claim": "some typos fail (near miss)"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\" || http.file_data contains \"Login failed\"", "window": 60, "max": 5, "claim": "under the 5-failures-in-60 s thresholds"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 293 frames (1..60000)
- PASS 'http.request' matches 54 frame(s), expected 15..∞
- PASS 'http' matches 108 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username="' matches 4 frame(s), expected 3..5 [claim: brute page used by a person]
- PASS 'http.request.method == "POST" && http.request.uri == "/login.php" && urlencoded-form.key == "password"' matches 7 frame(s), expected 7..9 [claim: login form used by people (setup login + 6 tries + logins)]
- PASS 'http.request.uri contains "password=" || (http.request.method == "POST" && http.request.uri == "/login.php")' matches 11 frame(s), at most 7 in any 60 s window, expected 0..10 in 60 s [claim: under the 10-in-60 s thresholds]
- PASS 'http.file_data contains "Username and/or password incorrect." || http.file_data contains "Login failed"' matches 6 frame(s), expected 3..∞ [claim: some typos fail (near miss)]
- PASS 'http.file_data contains "Username and/or password incorrect." || http.file_data contains "Login failed"' matches 6 frame(s), at most 4 in any 60 s window, expected 0..5 in 60 s [claim: under the 5-failures-in-60 s thresholds]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 9 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, CSRF token, resource loads) the description names; rates need a real capture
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
| `cyberlab-1093001-dvwa-brute-force-generator:latest` | `sha256:67d2a8e4c4b4` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `c206a38f55a60f50…` | same |
| [`gen/dvwa_selenium.py`](../gen/dvwa_selenium.py) | `5a1262aabd868321…` | same |
| [`gen/run.py`](../gen/run.py) | `c0b6ea12aea1c688…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093001.dvwa_brute_force`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
