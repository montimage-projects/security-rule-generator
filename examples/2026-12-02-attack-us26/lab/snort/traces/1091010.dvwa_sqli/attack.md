# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:32Z; regenerate with: cyberlab doc <lab> attack.pcap -->

A sqlmap run (User-Agent "sqlmap/1.10.11#pip (https://sqlmap.org)", boolean, error-based and UNION payloads in the id parameter, MySQL error pages in replies); rules 1091010 (SQLi in URI), 1091012 (sqlmap User-Agent) and 1091013 (MySQL syntax error in a reply) fire.

| | |
|---|---|
| Mission | Produce SQL-injection traces against DVWA (sqlmap run and manual GET/POST injections) and a benign DVWA browsing trace |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `1091010.dvwa_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:44:26Z |
| Frames | 566 (ether, pcap) |
| Duration | 4.970985 seconds (first packet 2026-12-02 20:44:05.979844 UTC) |
| Size | 396484 bytes |
| SHA-256 | `b7b3e587a6b83fad693ff7a594a6ad2a7752b70751d73ea1f331cf27bcbff4dd` |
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
  n0 -- "358 frames" --> n1
  n1 -- "208 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `2e:0e:42:4e:10:ee` | `generator` (built from `generator-image/`) | 358 | 208 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `96:55:2d:85:e4:9a` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 208 | 358 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (attack.mitre.org/techniques/T1190/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (fetched 2026-12-02) |
| Other | — | no CVE (DVWA is deliberately vulnerable |
| Other | — | no product CVE) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-66 execution flow (probe for injectable parameters, then extract data) on DVWA vulnerabilities/sqli (source low.php: $id concatenated into "SELECT first_name, last_name FROM users WHERE user_id = '$id'", errors printed with mysqli_error) → sqlmap 1.10.11 with its default User-Agent against id (techniques B,E,U; banner and current user), and a manual attacker in a browser-like client sending classic payloads by GET and by POST (low.php reads $_REQUEST).

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091010, 1091011, 1091012, 1091013; snort.sh probe http_inspect
- **Mission scope:** SQL injection against DVWA's "SQL Injection" page over cleartext HTTP (TCP 80), for Snort 3 rules sids 1091010-1091013 (issue #91, T1190 "SQL Injection" against DVWA)
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1190 → attack.pcap, attack-manual.pcap, benign.pcap

### Exchange

30 of 566 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 45838 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.008 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.010 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [9] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.013 s TCP POST /setup.php HTTP/1.1
  p0->>p1: [12] 0.013 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [14] 0.030 s HTTP HTTP/1.1 302 Found
  p0->>p1: [15] 0.031 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [16] 0.032 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [18] 2.034 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [19] 2.036 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [20] 2.038 s TCP POST /login.php HTTP/1.1
  p0->>p1: [21] 2.038 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [23] 2.040 s HTTP HTTP/1.1 302 Found
  p0->>p1: [24] 2.041 s HTTP GET /index.php HTTP/1.1
  p1-->>p0: [25] 2.043 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [27] 2.044 s HTTP GET /vulnerabilities/sqli/ HTTP/1.1
  p1-->>p0: [28] 2.046 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 2.554 s TCP 45842 → 80 [SYN]
  p0->>p1: [33] 2.554 s HTTP GET /vulnerabilities/sqli/?id=1#amp;Submit=Submit HTTP/…
  p1-->>p0: [35] 2.558 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 2.560 s TCP 45852 → 80 [SYN]
  p0->>p1: [40] 2.566 s TCP 45864 → 80 [SYN]
  p0->>p1: [43] 2.577 s TCP 45880 → 80 [SYN]
  p0->>p1: [46] 2.669 s HTTP GET /vulnerabilities/sqli/?id=1#amp;Submit=Submit#amp;sSod=…
  p1-->>p0: [47] 2.671 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 3.052 s HTTP GET /vulnerabilities/sqli/?id=1#amp;Submit=Submit HTTP/…
  p1-->>p0: [50] 3.055 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [52] 3.128 s HTTP GET /vulnerabilities/sqli/?id=7181#amp;Submit=Submit HT…
  Note over p0,p1: 536 more frame(s) not drawn, 180 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 16, 3, 0, 9, 12, 39, 53, 55, 89, 93, 65, 61, 42]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 378
  "TCP" : 188
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:566 bytes:387404
  ip                                     frames:566 bytes:387404
    tcp                                  frames:566 bytes:387404
      http                               frames:378 bytes:374186
        data-text-lines                  frames:187 bytes:292653
        urlencoded-form                  frames:2 bytes:299
          tcp.segments                   frames:2 bytes:299
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               208 294 kB        358 92 kB         566 387 kB        0.000000000         4.9710
```

Packets (first 40 of 566) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 45838 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761291378 TSecr=0 WS=128
    2   0.000023   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45838 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077628017 TSecr=2761291378 WS=128
    3   0.000042   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761291378 TSecr=4077628017
    4   0.000097   172.22.0.2 → 172.22.0.1   HTTP 293 GET /login.php HTTP/1.1 
    5   0.000116   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45838 [ACK] Seq=1 Ack=228 Win=65024 Len=0 TSval=4077628017 TSecr=2761291378
    6   0.007809   172.22.0.1 → 172.22.0.2   HTTP 1256 HTTP/1.1 200 OK  (text/html)
    7   0.007837   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=228 Ack=1191 Win=67072 Len=0 TSval=2761291386 TSecr=4077628025
    8   0.010266   172.22.0.2 → 172.22.0.1   HTTP 353 GET /setup.php HTTP/1.1 
    9   0.011533   172.22.0.1 → 172.22.0.2   HTTP 2068 HTTP/1.1 200 OK  (text/html)
   10   0.011564   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=515 Ack=3193 Win=71040 Len=0 TSval=2761291389 TSecr=4077628028
   11   0.013352   172.22.0.2 → 172.22.0.1   TCP 423 POST /setup.php HTTP/1.1  [TCP segment of a reassembled PDU]
   12   0.013385   172.22.0.2 → 172.22.0.1   HTTP 145 POST /setup.php HTTP/1.1  (application/x-www-form-urlencoded)
   13   0.013483   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45838 [ACK] Seq=3193 Ack=951 Win=64384 Len=0 TSval=4077628030 TSecr=2761291391
   14   0.029910   172.22.0.1 → 172.22.0.2   HTTP 403 HTTP/1.1 302 Found 
   15   0.031366   172.22.0.2 → 172.22.0.1   HTTP 353 GET /setup.php HTTP/1.1 
   16   0.032307   172.22.0.1 → 172.22.0.2   HTTP 2240 HTTP/1.1 200 OK  (text/html)
   17   0.032335   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=1238 Ack=5704 Win=78336 Len=0 TSval=2761291410 TSecr=4077628049
   18   2.034071   172.22.0.2 → 172.22.0.1   HTTP 353 GET /login.php HTTP/1.1 
   19   2.036301   172.22.0.1 → 172.22.0.2   HTTP 1116 HTTP/1.1 200 OK  (text/html)
   20   2.037866   172.22.0.2 → 172.22.0.1   TCP 423 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   21   2.037898   172.22.0.2 → 172.22.0.1   HTTP 154 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   22   2.037937   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45838 [ACK] Seq=6754 Ack=1970 Win=64128 Len=0 TSval=4077630055 TSecr=2761293416
   23   2.040001   172.22.0.1 → 172.22.0.2   HTTP 402 HTTP/1.1 302 Found 
   24   2.041259   172.22.0.2 → 172.22.0.1   HTTP 353 GET /index.php HTTP/1.1 
   25   2.042505   172.22.0.1 → 172.22.0.2   HTTP 3102 HTTP/1.1 200 OK  (text/html)
   26   2.042533   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=2257 Ack=10126 Win=85888 Len=0 TSval=2761293420 TSecr=4077630059
   27   2.044142   172.22.0.2 → 172.22.0.1   HTTP 379 GET /vulnerabilities/sqli/ HTTP/1.1 
   28   2.046467   172.22.0.1 → 172.22.0.2   HTTP 1837 HTTP/1.1 200 OK  (text/html)
   29   2.046487   172.22.0.2 → 172.22.0.1   TCP 66 45838 → 80 [ACK] Seq=2570 Ack=11897 Win=86784 Len=0 TSval=2761293424 TSecr=4077630063
   30   2.553999   172.22.0.2 → 172.22.0.1   TCP 74 45842 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761293932 TSecr=0 WS=128
   31   2.554029   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45842 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077630571 TSecr=2761293932 WS=128
   32   2.554055   172.22.0.2 → 172.22.0.1   TCP 66 45842 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761293932 TSecr=4077630571
   33   2.554110   172.22.0.2 → 172.22.0.1   HTTP 375 GET /vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1 
   34   2.554129   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45842 [ACK] Seq=1 Ack=310 Win=64896 Len=0 TSval=4077630571 TSecr=2761293932
   35   2.557722   172.22.0.1 → 172.22.0.2   HTTP 1859 HTTP/1.1 200 OK  (text/html)
   36   2.557751   172.22.0.2 → 172.22.0.1   TCP 66 45842 → 80 [ACK] Seq=310 Ack=1794 Win=67712 Len=0 TSval=2761293936 TSecr=4077630575
   37   2.560401   172.22.0.2 → 172.22.0.1   TCP 74 45852 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761293938 TSecr=0 WS=128
   38   2.560423   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45852 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077630577 TSecr=2761293938 WS=128
   39   2.560443   172.22.0.2 → 172.22.0.1   TCP 66 45852 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761293938 TSecr=4077630577
   40   2.565872   172.22.0.2 → 172.22.0.1   TCP 74 45864 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761293944 TSecr=0 WS=128
… 526 more
```

</details>

## Mechanism: SQL injection against DVWA (sqlmap and manual)

**Who is who:** the attacker (or client) is the lab `generator` service, running sqlmap 1.10.11 or a python-requests client with a Firefox User-Agent; the victim is the `victim` service, DVWA (Apache, PHP, MariaDB) on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  loop sqlmap probes
    A->>V: GET /vulnerabilities/sqli/?id=1 plus payload
    V-->>A: page, or MySQL syntax error
  end
```

DVWA low.php puts the id parameter inside a quoted SQL string and prints mysqli_error() on failure. An attacker closes the quote and adds boolean tests, UNION SELECT or error functions (CAPEC-66). A detector keys on SQL syntax in the URI or form body, on the sqlmap User-Agent, and on the MySQL error text in replies.

### In this trace

```mermaid
sequenceDiagram
  participant A as sqlmap
  participant V as DVWA
  loop about 180 requests
    A->>V: boolean, error-based, UNION payloads in id
    V-->>A: pages, 34 with a SQL error
  end
```

Real capture. Rules 1091010, 1091012 and 1091013 fire.

### References

- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) — the vulnerable query
- [sqlmap settings.py](https://github.com/sqlmapproject/sqlmap/blob/master/lib/core/settings.py) — default User-Agent
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) — SQL Injection

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"sqlmap/\"", "min": 20, "claim": "sqlmap default User-Agent"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/\" && http.request.uri contains \"UNION\"", "min": 1, "claim": "UNION payloads"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/\" && http.request.uri contains \"AND\"", "min": 1, "claim": "boolean payloads"},
  {"filter": "http.file_data contains \"You have an error in your SQL syntax\"", "min": 1, "claim": "MySQL error pages in replies"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 566 frames (1..30000)
- PASS 'http.user_agent contains "sqlmap/"' matches 181 frame(s), expected 20..∞ [claim: sqlmap default User-Agent]
- PASS 'http.request.uri contains "/vulnerabilities/sqli/" && http.request.uri contains "UNION"' matches 11 frame(s), expected 1..∞ [claim: UNION payloads]
- PASS 'http.request.uri contains "/vulnerabilities/sqli/" && http.request.uri contains "AND"' matches 73 frame(s), expected 1..∞ [claim: boolean payloads]
- PASS 'http.file_data contains "You have an error in your SQL syntax"' matches 34 frame(s), expected 1..∞ [claim: MySQL error pages in replies]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — DVWA and sqlmap are runnable; real request framing and real MySQL error pages are needed
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12; Apache, PHP, MariaDB in one container); generator built from python:3.12-slim + sqlmap 1.10.11 + requests 2.32.3
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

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
| `cyberlab-1091010-dvwa-sqli-generator:latest` | `sha256:bab7bcffc6bf` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `f2d8a04d0c3e3c9b…` | same |
| [`gen/dvwa.py`](../gen/dvwa.py) | `78ca0b9b362a808f…` | same |
| [`gen/run.py`](../gen/run.py) | `0aaf31d4fd6e58c2…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `07ab9012f18d8b43…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text

    Type: UNION query
    Title: MySQL UNION query (NULL) - 2 columns
    Payload: id=1' UNION ALL SELECT NULL,CONCAT(0x717a6a7071,0x7a556c485549544b6778674951574375635a6d6365666150484f4e75557a686d4877446855636d52,0x7178787a71)#&Submit=Submit
---
web server operating system: Linux Debian 9 (stretch)
web application technology: Apache 2.4.25
back-end DBMS: MySQL >= 5.1 (MariaDB fork)
banner: '10.1.26-MariaDB-0+deb9u1'
current user: 'app@localhost'

[*] ending @ 20:44:10 /2026-12-02/

sqlmap exit 0
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091010.dvwa_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
