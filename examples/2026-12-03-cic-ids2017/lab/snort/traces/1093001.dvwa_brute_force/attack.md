# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:17Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Mode DVWA Brute Force page: 81 GET /vulnerabilities/brute/?username=admin&password=..&Login=Login in about 3 minutes, 80 failures ("Username and/or password incorrect.") then success; more than 10 guesses in every 60 s.

| | |
|---|---|
| Mission | Produce password-guessing traces against DVWA driven by a real browser through Selenium (DVWA brute-force page by GET, DVWA login form by POST) and a benign trace of people logging in with typos |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html), [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) |
| Lab | `1093001.dvwa_brute_force` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:16:37Z |
| Frames | 615 (ether, pcap) |
| Duration | 143.131355 seconds (first packet 2026-12-03 09:13:59.454541 UTC) |
| Size | 482181 bytes |
| SHA-256 | `778bbb5ece116939f682bc16cad038f5c25013c5c873f1b78056a0cbdf77dacd` |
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
  n0 -- "399 frames" --> n1
  n1 -- "216 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `62:5e:7a:a6:1d:dd` | `generator` (built from `generator-image/`) | 399 | 216 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ca:30:9a:8b:08:80` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 216 | 399 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 615 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 54132 → 80 [SYN]
  p0->>p1: [4] 0.004 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.005 s TCP 54144 → 80 [SYN]
  p1-->>p0: [9] 0.010 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.022 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [12] 0.022 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [13] 0.022 s HTTP HTTP/1.1 200 OK  (text/css)
  p1-->>p0: [15] 0.023 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.023 s TCP 80 → 54144 [PSH, ACK]
  p1-->>p0: [19] 0.023 s TCP 80 → 54144 [PSH, ACK]
  p1-->>p0: [21] 0.023 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.051 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.051 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [26] 0.061 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [27] 0.063 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.069 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.070 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.070 s TCP 54146 → 80 [SYN]
  p0->>p1: [35] 0.070 s TCP 54162 → 80 [SYN]
  p0->>p1: [38] 0.070 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.071 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.071 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.072 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.072 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.072 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.073 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.073 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.197 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.211 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.213 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 585 more frame(s) not drawn, 240 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65", "70", "75", "80", "85", "90", "95", "100", "105", "110", "115", "120", "125", "130", "135", "140"]
  y-axis "frames"
  bar [79, 30, 18, 18, 18, 18, 18, 20, 18, 18, 20, 25, 18, 15, 15, 21, 22, 18, 18, 18, 18, 18, 20, 18, 18, 20, 25, 18, 15]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 364
  "TCP" : 251
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:615 bytes:472317
  ip                                     frames:615 bytes:472317
    tcp                                  frames:615 bytes:472317
      http                               frames:364 bytes:446919
        data-text-lines                  frames:171 bytes:318127
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:3 bytes:2401
        image-jfif                       frames:1 bytes:3895
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               216 345 kB        399 126 kB        615 472 kB        0.000000000       143.1314
```

Packets (first 40 of 615) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 54132 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806284853 TSecr=0 WS=128
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54132 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4122621492 TSecr=2806284853 WS=128
    3   0.000035   172.22.0.2 → 172.22.0.1   TCP 66 54132 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806284853 TSecr=4122621492
    4   0.004451   172.22.0.2 → 172.22.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.004499   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54132 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4122621496 TSecr=2806284857
    6   0.005411   172.22.0.2 → 172.22.0.1   TCP 74 54144 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806284858 TSecr=0 WS=128
    7   0.005427   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54144 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4122621497 TSecr=2806284858 WS=128
    8   0.005443   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806284858 TSecr=4122621497
    9   0.009862   172.22.0.1 → 172.22.0.2   HTTP 1256 HTTP/1.1 200 OK  (text/html)
   10   0.009896   172.22.0.2 → 172.22.0.1   TCP 66 54132 → 80 [ACK] Seq=439 Ack=1191 Win=67072 Len=0 TSval=2806284863 TSecr=4122621501
   11   0.021790   172.22.0.2 → 172.22.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.022198   172.22.0.2 → 172.22.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   13   0.022225   172.22.0.1 → 172.22.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   14   0.022227   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54144 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=4122621514 TSecr=2806284875
   15   0.022685   172.22.0.1 → 172.22.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.022708   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=2806284875 TSecr=4122621514
   17   0.022715   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 54144 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=4122621514 TSecr=2806284875 [TCP segment of a reassembled PDU]
   18   0.022723   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=2806284875 TSecr=4122621514
   19   0.022728   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 54144 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=4122621514 TSecr=2806284875 [TCP segment of a reassembled PDU]
   20   0.022734   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=2806284875 TSecr=4122621514
   21   0.022737   172.22.0.1 → 172.22.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.022742   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=2806284875 TSecr=4122621514
   23   0.051060   172.22.0.2 → 172.22.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.051393   172.22.0.1 → 172.22.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.051415   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=2806284904 TSecr=4122621543
   26   0.061397   172.22.0.2 → 172.22.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   27   0.063449   172.22.0.1 → 172.22.0.2   HTTP 2067 HTTP/1.1 200 OK  (text/html)
   28   0.063477   172.22.0.2 → 172.22.0.1   TCP 66 54144 → 80 [ACK] Seq=1380 Ack=13083 Win=91776 Len=0 TSval=2806284916 TSecr=4122621555
   29   0.063894   172.22.0.2 → 172.22.0.1   TCP 66 54132 → 80 [ACK] Seq=823 Ack=1932 Win=69888 Len=0 TSval=2806284917 TSecr=4122621514
   30   0.069160   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.069690   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.069807   172.22.0.2 → 172.22.0.1   TCP 74 54146 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806284922 TSecr=0 WS=128
   33   0.069829   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54146 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4122621561 TSecr=2806284922 WS=128
   34   0.069848   172.22.0.2 → 172.22.0.1   TCP 66 54146 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806284922 TSecr=4122621561
   35   0.070210   172.22.0.2 → 172.22.0.1   TCP 74 54162 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806284923 TSecr=0 WS=128
   36   0.070227   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54162 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4122621562 TSecr=2806284923 WS=128
   37   0.070244   172.22.0.2 → 172.22.0.1   TCP 66 54162 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806284923 TSecr=4122621562
   38   0.070477   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.070912   172.22.0.1 → 172.22.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.070937   172.22.0.2 → 172.22.0.1   TCP 66 54132 → 80 [ACK] Seq=1193 Ack=2747 Win=71296 Len=0 TSval=2806284924 TSecr=4122621563
… 575 more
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
  participant A as Selenium
  participant V as DVWA
  loop 81 guesses
    A->>V: GET /vulnerabilities/brute/?username=admin&password=..&Login=Login
    V-->>A: Username and/or password incorrect. (last: Welcome)
  end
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
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=\" && http.request.uri contains \"password=\" && http.request.uri contains \"Login=Login\"", "min": 81, "claim": "81 guesses by GET"},
  {"filter": "http.request.uri contains \"password=\"", "window": 60, "min": 11, "claim": ">10 guesses in 60 s (rule 1093001 threshold)"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\"", "min": 80, "claim": "80 failures"},
  {"filter": "http.file_data contains \"Username and/or password incorrect.\"", "window": 60, "min": 6, "claim": ">5 failures in 60 s (rule 1093003 threshold)"},
  {"filter": "http.file_data contains \"Welcome to the password protected area\"", "min": 1, "claim": "final success"},
  {"filter": "http.user_agent contains \"Chrome/\"", "min": 81, "claim": "real browser"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 615 frames (1..60000)
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username=" && http.request.uri contains "password=" && http.request.uri contains "Login=Login"' matches 81 frame(s), expected 81..∞ [claim: 81 guesses by GET]
- PASS 'http.request.uri contains "password="' matches 81 frame(s), at most 36 in any 60 s window, expected 11..∞ in 60 s [claim: >10 guesses in 60 s (rule 1093001 threshold)]
- PASS 'http.file_data contains "Username and/or password incorrect."' matches 80 frame(s), expected 80..∞ [claim: 80 failures]
- PASS 'http.file_data contains "Username and/or password incorrect."' matches 80 frame(s), at most 36 in any 60 s window, expected 6..∞ in 60 s [claim: >5 failures in 60 s (rule 1093003 threshold)]
- PASS 'http.file_data contains "Welcome to the password protected area"' matches 1 frame(s), expected 1..∞ [claim: final success]
- PASS 'http.user_agent contains "Chrome/"' matches 182 frame(s), expected 81..∞ [claim: real browser]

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

- **Generator:** lab - DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, CSRF token, resource loads) the description names; rates need a real capture
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093001-dvwa-brute-force-generator:latest` | `sha256:3fc95431ae7f` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093001.dvwa_brute_force`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
