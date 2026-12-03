# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:32Z; regenerate with: cyberlab doc <lab> attack.pcap -->

9 payloads on /vulnerabilities/sqli/?id=..&Submit=Submit (lone quote, tautologies, ORDER BY, UNION SELECT incl. information_schema) and 5 on /vulnerabilities/sqli_blind/ (boolean, SLEEP, SUBSTRING, subquery); the lone quote makes MySQL print a syntax error.

| | |
|---|---|
| Mission | Produce a short SQL-injection burst against DVWA driven by a real browser through Selenium, and a benign trace of ordinary ids and free text |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `1093020.dvwa_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:16:25Z |
| Frames | 186 (ether, pcap) |
| Duration | 29.776445 seconds (first packet 2026-12-03 09:15:39.780197 UTC) |
| Size | 135494 bytes |
| SHA-256 | `891e2a9b2603cbca7a705939a47fd9f041d4a45c230040ba81bb1f04abcb7614` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.24.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.24.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.24.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.24.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "117 frames" --> n1
  n1 -- "69 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `e2:66:02:4c:9c:c9` | `generator` (built from `generator-image/`) | 117 | 69 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `22:1b:de:53:3a:51` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 69 | 117 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (attack.mitre.org/techniques/T1190/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (capec.mitre.org, fetched 2026-12-03) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA sources fetched 2026-12-03 (vulnerabilities/sqli and sqli_blind low.php: id is put between quotes in the query, errors printed) -> a Selenium 4 script types classic manual payloads in the User ID field and clicks Submit, one every 1-2 s, about a minute in all

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093020, 1093021, 1093022
- **Mission scope:** SQL injection typed into DVWA's SQL Injection and SQL Injection (Blind) pages over cleartext HTTP (TCP 80) through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093020-1093022 (issue #90, CIC-IDS2017 "Web Attack - SQL Injection", short attack, DVWA attacked with an in-house Selenium framework)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Web Attack - SQL Injection -> attack.pcap, benign.pcap

### Exchange

30 of 186 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 56370 → 80 [SYN]
  p0->>p1: [4] 0.003 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.004 s TCP 56372 → 80 [SYN]
  p1-->>p0: [9] 0.008 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.018 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.019 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.019 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.020 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.020 s TCP 80 → 56372 [PSH, ACK]
  p1-->>p0: [19] 0.020 s TCP 80 → 56372 [PSH, ACK]
  p1-->>p0: [21] 0.020 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.045 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.045 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [26] 0.057 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [27] 0.059 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.065 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.066 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.066 s TCP 56380 → 80 [SYN]
  p0->>p1: [35] 0.066 s TCP 56382 → 80 [SYN]
  p0->>p1: [38] 0.066 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.066 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.067 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.067 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.067 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.067 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.069 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.069 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.182 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.202 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.203 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 156 more frame(s) not drawn, 84 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29"]
  y-axis "frames"
  bar [58, 0, 0, 9, 12, 21, 6, 0, 6, 3, 3, 6, 0, 6, 1, 5, 6, 0, 6, 0, 6, 6, 0, 5, 0, 2, 7, 0, 6, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 94
  "TCP" : 92
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:186 bytes:132494
  ip                                     frames:186 bytes:132494
    tcp                                  frames:186 bytes:132494
      http                               frames:94 bytes:117654
        data-text-lines                  frames:37 bytes:76599
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:3 bytes:2401
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                69 99 kB         117 33 kB         186 132 kB        0.000000000        29.7764
```

Packets (first 40 of 186) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 56370 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240778376 TSecr=0 WS=128
    2   0.000022   172.24.0.1 → 172.24.0.2   TCP 74 80 → 56370 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181364832 TSecr=3240778376 WS=128
    3   0.000040   172.24.0.2 → 172.24.0.1   TCP 66 56370 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240778376 TSecr=181364832
    4   0.002994   172.24.0.2 → 172.24.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.003024   172.24.0.1 → 172.24.0.2   TCP 66 80 → 56370 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=181364835 TSecr=3240778379
    6   0.003991   172.24.0.2 → 172.24.0.1   TCP 74 56372 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240778380 TSecr=0 WS=128
    7   0.004016   172.24.0.1 → 172.24.0.2   TCP 74 80 → 56372 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181364836 TSecr=3240778380 WS=128
    8   0.004039   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240778380 TSecr=181364836
    9   0.007805   172.24.0.1 → 172.24.0.2   HTTP 1257 HTTP/1.1 200 OK  (text/html)
   10   0.007829   172.24.0.2 → 172.24.0.1   TCP 66 56370 → 80 [ACK] Seq=439 Ack=1192 Win=67072 Len=0 TSval=3240778384 TSecr=181364840
   11   0.018308   172.24.0.2 → 172.24.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.018650   172.24.0.1 → 172.24.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.019288   172.24.0.2 → 172.24.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.019316   172.24.0.1 → 172.24.0.2   TCP 66 80 → 56372 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=181364852 TSecr=3240778396
   15   0.020257   172.24.0.1 → 172.24.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.020285   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=3240778397 TSecr=181364853
   17   0.020291   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 56372 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=181364853 TSecr=3240778396 [TCP segment of a reassembled PDU]
   18   0.020296   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=3240778397 TSecr=181364853
   19   0.020299   172.24.0.1 → 172.24.0.2   TCP 2962 80 → 56372 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=181364853 TSecr=3240778396 [TCP segment of a reassembled PDU]
   20   0.020303   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=3240778397 TSecr=181364853
   21   0.020304   172.24.0.1 → 172.24.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.020308   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=3240778397 TSecr=181364853
   23   0.045145   172.24.0.2 → 172.24.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.045326   172.24.0.1 → 172.24.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.045345   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=3240778422 TSecr=181364878
   26   0.057378   172.24.0.2 → 172.24.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   27   0.059046   172.24.0.1 → 172.24.0.2   HTTP 2067 HTTP/1.1 200 OK  (text/html)
   28   0.059072   172.24.0.2 → 172.24.0.1   TCP 66 56372 → 80 [ACK] Seq=1380 Ack=13083 Win=91776 Len=0 TSval=3240778435 TSecr=181364891
   29   0.059243   172.24.0.2 → 172.24.0.1   TCP 66 56370 → 80 [ACK] Seq=823 Ack=1933 Win=69888 Len=0 TSval=3240778436 TSecr=181364851
   30   0.065284   172.24.0.2 → 172.24.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.065599   172.24.0.1 → 172.24.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.065882   172.24.0.2 → 172.24.0.1   TCP 74 56380 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240778442 TSecr=0 WS=128
   33   0.065896   172.24.0.1 → 172.24.0.2   TCP 74 80 → 56380 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181364898 TSecr=3240778442 WS=128
   34   0.065906   172.24.0.2 → 172.24.0.1   TCP 66 56380 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240778442 TSecr=181364898
   35   0.066052   172.24.0.2 → 172.24.0.1   TCP 74 56382 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3240778442 TSecr=0 WS=128
   36   0.066058   172.24.0.1 → 172.24.0.2   TCP 74 80 → 56382 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=181364898 TSecr=3240778442 WS=128
   37   0.066064   172.24.0.2 → 172.24.0.1   TCP 66 56382 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3240778442 TSecr=181364898
   38   0.066189   172.24.0.2 → 172.24.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.066383   172.24.0.1 → 172.24.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.066398   172.24.0.2 → 172.24.0.1   TCP 66 56370 → 80 [ACK] Seq=1193 Ack=2748 Win=71296 Len=0 TSval=3240778443 TSecr=181364899
… 146 more
```

</details>

## Mechanism: SQL injection against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80 with MySQL, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA + MySQL)
  A->>V: GET /vulnerabilities/sqli/?id=1'&Submit=Submit
  V-->>A: You have an error in your SQL syntax
  A->>V: GET ?id=1' union select user, password from users#
  V-->>A: user names and password hashes
```

DVWA's SQL Injection page builds SELECT first_name, last_name FROM users WHERE user_id = '$id' from the id parameter and prints MySQL errors; the Blind page runs the same query and only says whether the user exists. The attacker closes the quote and appends boolean tests, ORDER BY, UNION SELECT, a SLEEP or a subquery. A detector looks for SQL syntax after a quote, UNION SELECT and injection functions in the decoded URI, and for the MySQL error text in the reply.

### In this trace

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: 9 x sqli/?id= (quote, tautology, ORDER BY, UNION SELECT)
  A->>V: 5 x sqli_blind/?id= (boolean, SLEEP, SUBSTRING, subquery)
```

### References

- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) - quoted id, mysqli_error printed
- [DVWA sqli_blind low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli_blind/source/low.php) - blind variant
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) - SQL Injection

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "min": 9, "claim": "9 payloads on the SQLi page"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli_blind/?id=\"", "min": 5, "claim": "5 payloads on the blind page"},
  {"filter": "http.request.uri contains \"union+select\" || http.request.uri contains \"UNION+SELECT\"", "min": 3, "claim": "UNION SELECT"},
  {"filter": "http.request.uri contains \"sleep%282%29\"", "min": 1, "claim": "time-based"},
  {"filter": "http.file_data contains \"You have an error in your SQL syntax\"", "min": 1, "claim": "MySQL syntax error reply"},
  {"filter": "http.request.uri contains \"?id=\"", "window": 120, "min": 14, "claim": "short burst: all payloads within 2 minutes"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 186 frames (1..30000)
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 9 frame(s), expected 9..∞ [claim: 9 payloads on the SQLi page]
- PASS 'http.request.uri contains "/vulnerabilities/sqli_blind/?id="' matches 5 frame(s), expected 5..∞ [claim: 5 payloads on the blind page]
- PASS 'http.request.uri contains "union+select" || http.request.uri contains "UNION+SELECT"' matches 3 frame(s), expected 3..∞ [claim: UNION SELECT]
- PASS 'http.request.uri contains "sleep%282%29"' matches 1 frame(s), expected 1..∞ [claim: time-based]
- PASS 'http.file_data contains "You have an error in your SQL syntax"' matches 1 frame(s), expected 1..∞ [claim: MySQL syntax error reply]
- PASS 'http.request.uri contains "?id="' matches 14 frame(s), at most 14 in any 120 s window, expected 14..∞ in 120 s [claim: short burst: all payloads within 2 minutes]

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

- **Generator:** lab - DVWA is runnable; Selenium gives the real browser encoding; the error reply needs the real MySQL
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
| `cyberlab-1093020-dvwa-sqli-generator:latest` | `sha256:256986cd3102` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `39489235ab8da292…` | same |
| [`gen/dvwa_selenium.py`](../gen/dvwa_selenium.py) | `5a1262aabd868321…` | same |
| [`gen/run.py`](../gen/run.py) | `e9b2dcce4833077a…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093020.dvwa_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
