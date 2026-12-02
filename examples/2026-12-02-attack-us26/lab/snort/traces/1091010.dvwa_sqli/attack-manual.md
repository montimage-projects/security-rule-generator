# attack-manual.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:32Z; regenerate with: cyberlab doc <lab> attack-manual.pcap -->

Manual injections with a Firefox User-Agent: GET id=1' (error), id=1' OR '1'='1, UNION SELECT user,password FROM users#, and the same as POST bodies; rules 1091010, 1091011 (SQLi in POST body) and 1091013 fire, rule 1091012 stays silent.

| | |
|---|---|
| Mission | Produce SQL-injection traces against DVWA (sqlmap run and manual GET/POST injections) and a benign DVWA browsing trace |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `1091010.dvwa_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:44:56Z |
| Frames | 54 (ether, pcap) |
| Duration | 5.076081 seconds (first packet 2026-12-02 20:44:36.015466 UTC) |
| Size | 31249 bytes |
| SHA-256 | `0fb7f3d2a0216f2c2af6e641f0ee91ac76332655c4f77cb22e8c48872180f0c5` |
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
  n0 -- "33 frames" --> n1
  n1 -- "21 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `12:d0:f8:5b:f2:e9` | `generator` (built from `generator-image/`) | 33 | 21 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `a2:40:0f:98:38:7c` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 21 | 33 | Docker, while the lab ran |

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

30 of 54 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 55876 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.008 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.010 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [9] 0.011 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.013 s TCP POST /setup.php HTTP/1.1
  p0->>p1: [12] 0.014 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [14] 0.030 s HTTP HTTP/1.1 302 Found
  p0->>p1: [15] 0.031 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [16] 0.032 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [18] 2.035 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [19] 2.037 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [20] 2.038 s TCP POST /login.php HTTP/1.1
  p0->>p1: [21] 2.038 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [23] 2.041 s HTTP HTTP/1.1 302 Found
  p0->>p1: [24] 2.042 s HTTP GET /index.php HTTP/1.1
  p1-->>p0: [25] 2.043 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [27] 2.045 s HTTP GET /vulnerabilities/sqli/ HTTP/1.1
  p1-->>p0: [28] 2.047 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 2.049 s HTTP GET /vulnerabilities/sqli/?id=1#37;27#amp;Submit=Submit HT…
  p1-->>p0: [31] 2.050 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [33] 2.552 s HTTP GET /vulnerabilities/sqli/?id=1#37;27+OR+#37;271#37;27#37;3D#37;27…
  p1-->>p0: [34] 2.555 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [36] 3.057 s HTTP GET /vulnerabilities/sqli/?id=1#37;27+UNION+SELECT+use…
  p1-->>p0: [37] 3.060 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [39] 3.562 s HTTP GET /vulnerabilities/sqli/?id=#37;25#37;27+OR+1#37;3D1+#37;23#amp;S…
  p1-->>p0: [40] 3.565 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [42] 4.067 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [43] 4.067 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/…
  p1-->>p0: [45] 4.069 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 24 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 0, 3, 0, 0, 3, 0, 3, 0, 0, 5, 0, 5, 0, 0, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 28
  "TCP" : 26
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:54 bytes:30361
  ip                                     frames:54 bytes:30361
    tcp                                  frames:54 bytes:30361
      http                               frames:28 bytes:27149
        data-text-lines                  frames:12 bytes:22044
        urlencoded-form                  frames:4 bytes:535
          tcp.segments                   frames:4 bytes:535
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                21 23 kB          33 7042 bytes      54 30 kB         0.000000000         5.0761
```

Packets (first 40 of 54) (`tshark -n -r attack-manual.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 55876 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761321413 TSecr=0 WS=128
    2   0.000024   172.22.0.1 → 172.22.0.2   TCP 74 80 → 55876 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077658053 TSecr=2761321413 WS=128
    3   0.000054   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761321414 TSecr=4077658053
    4   0.000110   172.22.0.2 → 172.22.0.1   HTTP 293 GET /login.php HTTP/1.1 
    5   0.000130   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55876 [ACK] Seq=1 Ack=228 Win=65024 Len=0 TSval=4077658053 TSecr=2761321414
    6   0.007921   172.22.0.1 → 172.22.0.2   HTTP 1257 HTTP/1.1 200 OK  (text/html)
    7   0.007966   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=228 Ack=1192 Win=67072 Len=0 TSval=2761321421 TSecr=4077658060
    8   0.010350   172.22.0.2 → 172.22.0.1   HTTP 353 GET /setup.php HTTP/1.1 
    9   0.011492   172.22.0.1 → 172.22.0.2   HTTP 2064 HTTP/1.1 200 OK  (text/html)
   10   0.011527   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=515 Ack=3190 Win=71040 Len=0 TSval=2761321425 TSecr=4077658064
   11   0.013497   172.22.0.2 → 172.22.0.1   TCP 423 POST /setup.php HTTP/1.1  [TCP segment of a reassembled PDU]
   12   0.013533   172.22.0.2 → 172.22.0.1   HTTP 145 POST /setup.php HTTP/1.1  (application/x-www-form-urlencoded)
   13   0.013655   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55876 [ACK] Seq=3190 Ack=951 Win=64384 Len=0 TSval=4077658066 TSecr=2761321427
   14   0.029857   172.22.0.1 → 172.22.0.2   HTTP 403 HTTP/1.1 302 Found 
   15   0.031385   172.22.0.2 → 172.22.0.1   HTTP 353 GET /setup.php HTTP/1.1 
   16   0.032397   172.22.0.1 → 172.22.0.2   HTTP 2241 HTTP/1.1 200 OK  (text/html)
   17   0.032423   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=1238 Ack=5702 Win=78336 Len=0 TSval=2761321446 TSecr=4077658085
   18   2.034527   172.22.0.2 → 172.22.0.1   HTTP 353 GET /login.php HTTP/1.1 
   19   2.036861   172.22.0.1 → 172.22.0.2   HTTP 1115 HTTP/1.1 200 OK  (text/html)
   20   2.038439   172.22.0.2 → 172.22.0.1   TCP 423 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   21   2.038471   172.22.0.2 → 172.22.0.1   HTTP 154 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   22   2.038512   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55876 [ACK] Seq=6751 Ack=1970 Win=64128 Len=0 TSval=4077660091 TSecr=2761323452
   23   2.040605   172.22.0.1 → 172.22.0.2   HTTP 402 HTTP/1.1 302 Found 
   24   2.041937   172.22.0.2 → 172.22.0.1   HTTP 353 GET /index.php HTTP/1.1 
   25   2.043190   172.22.0.1 → 172.22.0.2   HTTP 3102 HTTP/1.1 200 OK  (text/html)
   26   2.043218   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=2257 Ack=10123 Win=85504 Len=0 TSval=2761323457 TSecr=4077660096
   27   2.044759   172.22.0.2 → 172.22.0.1   HTTP 379 GET /vulnerabilities/sqli/ HTTP/1.1 
   28   2.047305   172.22.0.1 → 172.22.0.2   HTTP 1837 HTTP/1.1 200 OK  (text/html)
   29   2.047326   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=2570 Ack=11894 Win=86272 Len=0 TSval=2761323461 TSecr=4077660100
   30   2.048914   172.22.0.2 → 172.22.0.1   HTTP 401 GET /vulnerabilities/sqli/?id=1%27&Submit=Submit HTTP/1.1 
   31   2.050324   172.22.0.1 → 172.22.0.2   HTTP 571 HTTP/1.1 200 OK  (text/html)
   32   2.091110   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=2905 Ack=12399 Win=87168 Len=0 TSval=2761323505 TSecr=4077660103
   33   2.552336   172.22.0.2 → 172.22.0.1   HTTP 419 GET /vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit HTTP/1.1 
   34   2.554657   172.22.0.1 → 172.22.0.2   HTTP 1919 HTTP/1.1 200 OK  (text/html)
   35   2.554689   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=3258 Ack=14252 Win=86272 Len=0 TSval=2761323968 TSecr=4077660607
   36   3.056994   172.22.0.2 → 172.22.0.1   HTTP 445 GET /vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2C+password+FROM+users%23&Submit=Submit HTTP/1.1 
   37   3.059852   172.22.0.1 → 172.22.0.2   HTTP 2050 HTTP/1.1 200 OK  (text/html)
   38   3.059879   172.22.0.2 → 172.22.0.1   TCP 66 55876 → 80 [ACK] Seq=3637 Ack=16236 Win=86144 Len=0 TSval=2761324473 TSecr=4077661112
   39   3.561985   172.22.0.2 → 172.22.0.1   HTTP 416 GET /vulnerabilities/sqli/?id=%25%27+OR+1%3D1+%23&Submit=Submit HTTP/1.1 
   40   3.564766   172.22.0.1 → 172.22.0.2   HTTP 1919 HTTP/1.1 200 OK  (text/html)
… 14 more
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
  participant A as Manual attacker
  participant V as DVWA
  A->>V: 4 GET payloads
  A->>V: 2 POST payloads
  V-->>A: results, one SQL error
```

Real capture. Rules 1091010, 1091011 and 1091013 fire.

### References

- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) — the vulnerable query
- [sqlmap settings.py](https://github.com/sqlmapproject/sqlmap/blob/master/lib/core/settings.py) — default User-Agent
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) — SQL Injection

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"GET\" && http.request.uri contains \"UNION\"", "min": 1, "claim": "UNION by GET"},
  {"filter": "http.request.method == \"POST\" && urlencoded-form.value contains \"UNION\"", "min": 1, "claim": "UNION by POST"},
  {"filter": "http.request.method == \"POST\" && urlencoded-form.value contains \"OR\"", "min": 1, "claim": "OR '1'='1 by POST"},
  {"filter": "http.file_data contains \"You have an error in your SQL syntax\"", "min": 1, "claim": "error page from a lone quote"},
  {"filter": "http.user_agent contains \"sqlmap\"", "max": 0, "claim": "browser-like User-Agent"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 54 frames (1..30000)
- PASS 'http.request.method == "GET" && http.request.uri contains "UNION"' matches 1 frame(s), expected 1..∞ [claim: UNION by GET]
- PASS 'http.request.method == "POST" && urlencoded-form.value contains "UNION"' matches 1 frame(s), expected 1..∞ [claim: UNION by POST]
- PASS 'http.request.method == "POST" && urlencoded-form.value contains "OR"' matches 1 frame(s), expected 1..∞ [claim: OR '1'='1 by POST]
- PASS 'http.file_data contains "You have an error in your SQL syntax"' matches 1 frame(s), expected 1..∞ [claim: error page from a lone quote]
- PASS 'http.user_agent contains "sqlmap"' matches 0 frame(s), expected 0..0 [claim: browser-like User-Agent]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-manual"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-manual.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack-manual.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — DVWA and sqlmap are runnable; real request framing and real MySQL error pages are needed
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12; Apache, PHP, MariaDB in one container); generator built from python:3.12-slim + sqlmap 1.10.11 + requests 2.32.3
- **Command:** `cyberlab run <lab> attack-manual`
- **Environment:** `MODE=attack-manual`, `PCAP=attack-manual`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-manual.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091010-dvwa-sqli-generator:latest` | `sha256:3d4a3f3cf399` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 1 lines of [`attack-manual.generator.log`](attack-manual.generator.log)):

```text
done attack-manual
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091010.dvwa_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-manual` with the copy as `<lab-dir>`. It regenerates `out/attack-manual.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
