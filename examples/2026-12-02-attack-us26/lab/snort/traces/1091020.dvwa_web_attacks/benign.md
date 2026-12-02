# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:12:39Z; regenerate with: cyberlab doc <lab> benign.pcap -->

The same Selenium browser logs in once, uses every module with legitimate input (one correct login on the brute page, ip=127.0.0.1, name=Alice, a guestbook message, page=include.php) and reads the instructions; rules 1091020-1091024 stay silent.

| | |
|---|---|
| Mission | Produce DVWA web-application attack traces driven by a real browser through Selenium (brute force, OS command injection, reflected and stored XSS, file inclusion) and a benign Selenium browsing trace |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `1091020.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:53:19Z |
| Frames | 135 (ether, pcap) |
| Duration | 12.817410 seconds (first packet 2026-12-02 20:52:51.985346 UTC) |
| Size | 92844 bytes |
| SHA-256 | `54fa5a6f7207d8922ac286ad6df7f770842c5bd835524cf042525eda84553c8f` |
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
  n0 -- "82 frames" --> n1
  n1 -- "53 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `f6:4e:88:40:60:11` | `generator` (built from `generator-image/`) | 82 | 53 | Docker, while the lab ran |
| Server | `172.22.0.1` | `ae:4c:db:38:d9:d8` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 53 | 82 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (attack.mitre.org/techniques/T1210/, fetched 2026-12-02 |
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (fetched 2026-12-02 |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting |
| Attack pattern (CAPEC) | [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) | OS Command Injection |
| Attack pattern (CAPEC) | [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) | Path Traversal |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (each fetched 2026-12-02 with fetch_intel.py |
| Other | — | the dataset label) |
| Other | — | DVWA is a public-facing web application) |
| Other | — | see rulegen/snort.md) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA module sources (vulnerabilities/brute, exec, xss_r, xss_s, fi; low.php of each) → a Selenium 4 script drives headless Chromium the way a person would: fills the forms and clicks the buttons (brute-force login form, ping form, name form, guestbook) or types the URL (file inclusion), on security level "low".

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091020, 1091021, 1091022, 1091023, 1091024; snort.sh probe http_inspect
- **Mission scope:** web-application attacks against DVWA's vulnerable modules over cleartext HTTP (TCP 80), sent through a Selenium-driven headless Chromium, for Snort 3 rules sids 1091020-1091024 (issue #91, T1210 "Web application attack", tools "DVWA, In-house selenium framework")
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1210 → attack-brute.pcap, attack-cmdi.pcap, attack-xss.pcap, attack-lfi.pcap, benign.pcap

### Exchange

30 of 135 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 58020 → 80 [SYN]
  p0->>p1: [4] 0.004 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.009 s TCP 58034 → 80 [SYN]
  p1-->>p0: [9] 0.010 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.024 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.025 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.025 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.025 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.025 s TCP 80 → 58034 [PSH, ACK]
  p1-->>p0: [19] 0.025 s TCP 80 → 58034 [PSH, ACK]
  p1-->>p0: [21] 0.025 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.041 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.041 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [26] 0.058 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [27] 0.060 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.068 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.068 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.069 s TCP 58048 → 80 [SYN]
  p0->>p1: [35] 0.069 s TCP 58064 → 80 [SYN]
  p0->>p1: [38] 0.069 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.070 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.070 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.070 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.071 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.071 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.072 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.073 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.197 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.212 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.214 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 105 more frame(s) not drawn, 65 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11", "11.5", "12", "12.5"]
  y-axis "frames"
  bar [58, 0, 0, 0, 0, 0, 0, 9, 3, 9, 15, 0, 9, 5, 0, 0, 0, 0, 0, 6, 3, 0, 6, 3, 0, 9]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 73
  "HTTP" : 62
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:135 bytes:90660
  ip                                     frames:135 bytes:90660
    tcp                                  frames:135 bytes:90660
      http                               frames:62 bytes:77074
        data-text-lines                  frames:20 bytes:42166
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:5 bytes:3989
        image-jfif                       frames:1 bytes:3895
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                53 68 kB          82 21 kB         135 90 kB         0.000000000        12.8174
```

Packets (first 40 of 135) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 58020 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761817383 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58020 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078154022 TSecr=2761817383 WS=128
    3   0.000042   172.22.0.2 → 172.22.0.1   TCP 66 58020 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761817383 TSecr=4078154022
    4   0.004226   172.22.0.2 → 172.22.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.004268   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58020 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4078154027 TSecr=2761817388
    6   0.009351   172.22.0.2 → 172.22.0.1   TCP 74 58034 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761817393 TSecr=0 WS=128
    7   0.009375   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58034 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078154032 TSecr=2761817393 WS=128
    8   0.009394   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761817393 TSecr=4078154032
    9   0.010498   172.22.0.1 → 172.22.0.2   HTTP 1257 HTTP/1.1 200 OK  (text/html)
   10   0.010528   172.22.0.2 → 172.22.0.1   TCP 66 58020 → 80 [ACK] Seq=439 Ack=1192 Win=67072 Len=0 TSval=2761817394 TSecr=4078154033
   11   0.024318   172.22.0.2 → 172.22.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.024699   172.22.0.1 → 172.22.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.024739   172.22.0.2 → 172.22.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.024770   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58034 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=4078154047 TSecr=2761817408
   15   0.025182   172.22.0.1 → 172.22.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.025212   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=2761817409 TSecr=4078154048
   17   0.025220   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 58034 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=4078154048 TSecr=2761817408 [TCP segment of a reassembled PDU]
   18   0.025229   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=2761817409 TSecr=4078154048
   19   0.025234   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 58034 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=4078154048 TSecr=2761817408 [TCP segment of a reassembled PDU]
   20   0.025240   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=2761817409 TSecr=4078154048
   21   0.025244   172.22.0.1 → 172.22.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.025251   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=2761817409 TSecr=4078154048
   23   0.040850   172.22.0.2 → 172.22.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.041093   172.22.0.1 → 172.22.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.041124   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=2761817425 TSecr=4078154064
   26   0.057695   172.22.0.2 → 172.22.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   27   0.060155   172.22.0.1 → 172.22.0.2   HTTP 2065 HTTP/1.1 200 OK  (text/html)
   28   0.060195   172.22.0.2 → 172.22.0.1   TCP 66 58034 → 80 [ACK] Seq=1380 Ack=13081 Win=91776 Len=0 TSval=2761817444 TSecr=4078154083
   29   0.065096   172.22.0.2 → 172.22.0.1   TCP 66 58020 → 80 [ACK] Seq=823 Ack=1933 Win=69888 Len=0 TSval=2761817449 TSecr=4078154047
   30   0.067975   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.068437   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.068669   172.22.0.2 → 172.22.0.1   TCP 74 58048 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761817452 TSecr=0 WS=128
   33   0.068693   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58048 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078154091 TSecr=2761817452 WS=128
   34   0.068717   172.22.0.2 → 172.22.0.1   TCP 66 58048 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761817452 TSecr=4078154091
   35   0.069103   172.22.0.2 → 172.22.0.1   TCP 74 58064 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761817453 TSecr=0 WS=128
   36   0.069122   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58064 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078154092 TSecr=2761817453 WS=128
   37   0.069139   172.22.0.2 → 172.22.0.1   TCP 66 58064 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761817453 TSecr=4078154092
   38   0.069394   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.069706   172.22.0.1 → 172.22.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.069737   172.22.0.2 → 172.22.0.1   TCP 66 58020 → 80 [ACK] Seq=1193 Ack=2748 Win=71296 Len=0 TSval=2761817453 TSecr=4078154092
… 95 more
```

</details>

## Mechanism: Web-application attacks on DVWA through Selenium (brute force, command injection, XSS, file inclusion)

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  A->>V: brute-force form, ping form, name form, guestbook, page parameter
  V-->>A: pages with the injected results
```

Each DVWA module at level low passes input straight to a dangerous sink: a SQL login check (brute), shell_exec (exec), the page HTML (xss_r, xss_s) and include() (fi). The Selenium script fills the forms and clicks the buttons the way a person would, so requests carry a real Chromium framing. A detector keys on the attack strings in the URI or form body and on the rate of password guesses.

### In this trace

```mermaid
sequenceDiagram
  participant C as User (Selenium)
  participant V as DVWA
  C->>V: one correct login, ip=127.0.0.1, name=Alice, guestbook text, page=include.php
```

Real capture. Rules 1091020-1091024 stay silent.

### References

- [DVWA vulnerabilities sources](https://github.com/digininja/DVWA/tree/master/vulnerabilities) — brute, exec, xss_r, xss_s, fi low.php
- [MITRE ATT&CK T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services (dataset label)
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) — Cross-Site Scripting
- [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) — OS Command Injection
- [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) — Path Traversal
- [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) — Password Brute Forcing

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 15},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=\"", "min": 1, "max": 2, "claim": "one legitimate login on the brute page"},
  {"filter": "http.request.uri contains \"password=\"", "window": 60, "max": 10, "claim": "under the rule 1091024 threshold"},
  {"filter": "urlencoded-form.value == \"127.0.0.1\"", "min": 1, "claim": "legitimate ping"},
  {"filter": "http.request.uri contains \"name=Alice\"", "min": 1, "claim": "legitimate name"},
  {"filter": "http.request.uri contains \"page=include.php\"", "min": 1, "claim": "legitimate page"},
  {"filter": "http.request.uri contains \"%3C\" || http.request.uri contains \"../\" || http.request.uri contains \"etc/passwd\" || urlencoded-form.value contains \"<\" || urlencoded-form.value contains \";\"", "max": 0, "claim": "no attack marker"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 135 frames (1..30000)
- PASS 'http.request' matches 31 frame(s), expected 15..∞
- PASS 'http' matches 62 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username="' matches 1 frame(s), expected 1..2 [claim: one legitimate login on the brute page]
- PASS 'http.request.uri contains "password="' matches 1 frame(s), at most 1 in any 60 s window, expected 0..10 in 60 s [claim: under the rule 1091024 threshold]
- PASS 'urlencoded-form.value == "127.0.0.1"' matches 1 frame(s), expected 1..∞ [claim: legitimate ping]
- PASS 'http.request.uri contains "name=Alice"' matches 1 frame(s), expected 1..∞ [claim: legitimate name]
- PASS 'http.request.uri contains "page=include.php"' matches 1 frame(s), expected 1..∞ [claim: legitimate page]
- PASS 'http.request.uri contains "%3C" || http.request.uri contains "../" || http.request.uri contains "etc/passwd" || urlencoded-form.value contains "<" || urlencoded-form.value contains ";"' matches 0 frame(s), expected 0..0 [claim: no attack marker]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 10 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, resource loads) the task describes
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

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
| `cyberlab-1091020-dvwa-web-attacks-generator:latest` | `sha256:4da4be9ecda2` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `bac5c1a2f268850e…` | same |
| [`gen/run.py`](../gen/run.py) | `3d7ed33759028b06…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091020.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
