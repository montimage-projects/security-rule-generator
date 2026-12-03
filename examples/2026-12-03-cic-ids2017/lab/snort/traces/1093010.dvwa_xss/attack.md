# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:02:17Z; regenerate with: cyberlab doc <lab> attack.pcap -->

8 reflected payloads in /vulnerabilities/xss_r/?name=, 4 stored payloads POSTed to /vulnerabilities/xss_s/, 3 DOM payloads in /vulnerabilities/xss_d/?default=, 1 double-encoded try.

| | |
|---|---|
| Mission | Produce reflected, stored and DOM XSS traces against DVWA driven by a real browser through Selenium, and a benign trace of ordinary input on the same pages |
| Standards | [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) |
| Lab | `1093010.dvwa_xss` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:18:40Z |
| Frames | 207 (ether, pcap) |
| Duration | 34.861220 seconds (first packet 2026-12-03 09:17:49.014971 UTC) |
| Size | 139081 bytes |
| SHA-256 | `00fbddaacb98fa1abc1eaa49cb0d8377305b2119cce0bf81603010aef0776060` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.26.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.26.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.26.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.26.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "131 frames" --> n1
  n1 -- "76 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.26.0.2` | `3a:87:ce:f6:f6:cb` | `generator` (built from `generator-image/`) | 131 | 76 | Docker, while the lab ran |
| Victim | `172.26.0.1` | `c2:62:93:d8:1c:ed` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 76 | 131 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | Command and Scripting Interpreter: JavaScript (attack.mitre.org/techniques/T1059/007/, fetched 2026-12-03 |
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting (XSS) |
| Attack pattern (CAPEC) | [CAPEC-591](https://capec.mitre.org/data/definitions/591.html) | Reflected XSS |
| Attack pattern (CAPEC) | [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) | Stored XSS (capec.mitre.org, fetched 2026-12-03) |
| Other | — | the injected script runs in the victim's browser) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA sources fetched 2026-12-03 (vulnerabilities/xss_r, xss_s low.php; xss_d index.php) -> a Selenium 4 script types payloads in the forms and clicks, or opens the URL with the payload; script tags (mixed case), img/svg/body/iframe event handlers, javascript: URLs, one double-encoded try

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093010, 1093011
- **Mission scope:** cross-site scripting payloads sent to DVWA over cleartext HTTP (TCP 80) through a Selenium-driven headless Chromium, for Snort 3 rules sids 1093010-1093011 (issue #90, CIC-IDS2017 "Web Attack - XSS", DVWA attacked with an in-house Selenium framework)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Web Attack - XSS -> attack.pcap, benign.pcap

### Exchange

30 of 207 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.26.0.2
  participant p1 as Victim<br/>172.26.0.1
  p0->>p1: [1] 0.000 s TCP 37870 → 80 [SYN]
  p0->>p1: [4] 0.010 s TCP 37882 → 80 [SYN]
  p0->>p1: [7] 0.083 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [9] 0.089 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.100 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.101 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.101 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.101 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.101 s TCP 80 → 37882 [PSH, ACK]
  p1-->>p0: [19] 0.101 s TCP 80 → 37882 [PSH, ACK]
  p1-->>p0: [21] 0.101 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.132 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.132 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [26] 0.140 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [28] 0.144 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.148 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.148 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.148 s TCP 37896 → 80 [SYN]
  p0->>p1: [35] 0.149 s TCP 37906 → 80 [SYN]
  p0->>p1: [38] 0.149 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.149 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.150 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.150 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.150 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.150 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.151 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.152 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.227 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [55] 0.328 s HTTP HTTP/1.1 302 Found
  p0->>p1: [57] 0.329 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 177 more frame(s) not drawn, 91 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34"]
  y-axis "frames"
  bar [60, 3, 39, 6, 9, 6, 6, 6, 6, 9, 6, 6, 12, 12, 0, 9, 6, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 108
  "TCP" : 99
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:207 bytes:135745
  ip                                     frames:207 bytes:135745
    tcp                                  frames:207 bytes:135745
      http                               frames:108 bytes:120443
        data-text-lines                  frames:44 bytes:74933
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:7 bytes:5742
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.26.0.2           <-> 172.26.0.1                76 97 kB         131 37 kB         207 135 kB        0.000000000        34.8612
```

Packets (first 40 of 207) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.26.0.2 → 172.26.0.1   TCP 74 37870 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1074711442 TSecr=0 WS=128
    2   0.000029   172.26.0.1 → 172.26.0.2   TCP 74 80 → 37870 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1651607270 TSecr=1074711442 WS=128
    3   0.000054   172.26.0.2 → 172.26.0.1   TCP 66 37870 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=1074711442 TSecr=1651607270
    4   0.010266   172.26.0.2 → 172.26.0.1   TCP 74 37882 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1074711452 TSecr=0 WS=128
    5   0.010300   172.26.0.1 → 172.26.0.2   TCP 74 80 → 37882 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1651607280 TSecr=1074711452 WS=128
    6   0.010328   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=1074711452 TSecr=1651607280
    7   0.083088   172.26.0.2 → 172.26.0.1   HTTP 504 GET /login.php HTTP/1.1 
    8   0.083111   172.26.0.1 → 172.26.0.2   TCP 66 80 → 37870 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=1651607353 TSecr=1074711525
    9   0.088931   172.26.0.1 → 172.26.0.2   HTTP 1258 HTTP/1.1 200 OK  (text/html)
   10   0.088964   172.26.0.2 → 172.26.0.1   TCP 66 37870 → 80 [ACK] Seq=439 Ack=1193 Win=67072 Len=0 TSval=1074711531 TSecr=1651607359
   11   0.100339   172.26.0.2 → 172.26.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.100585   172.26.0.1 → 172.26.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.100605   172.26.0.2 → 172.26.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.100624   172.26.0.1 → 172.26.0.2   TCP 66 80 → 37882 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=1651607371 TSecr=1074711543
   15   0.100850   172.26.0.1 → 172.26.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.100865   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=1074711543 TSecr=1651607371
   17   0.100869   172.26.0.1 → 172.26.0.2   TCP 2962 80 → 37882 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=1651607371 TSecr=1074711543 [TCP segment of a reassembled PDU]
   18   0.100873   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=1074711543 TSecr=1651607371
   19   0.100875   172.26.0.1 → 172.26.0.2   TCP 2962 80 → 37882 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=1651607371 TSecr=1074711543 [TCP segment of a reassembled PDU]
   20   0.100878   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=1074711543 TSecr=1651607371
   21   0.100880   172.26.0.1 → 172.26.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.100882   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=1074711543 TSecr=1651607371
   23   0.131804   172.26.0.2 → 172.26.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.131997   172.26.0.1 → 172.26.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.132023   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=1074711574 TSecr=1651607402
   26   0.140190   172.26.0.2 → 172.26.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   27   0.142464   172.26.0.2 → 172.26.0.1   TCP 66 37870 → 80 [ACK] Seq=823 Ack=1934 Win=69888 Len=0 TSval=1074711585 TSecr=1651607371
   28   0.144212   172.26.0.1 → 172.26.0.2   HTTP 2062 HTTP/1.1 200 OK  (text/html)
   29   0.144295   172.26.0.2 → 172.26.0.1   TCP 66 37882 → 80 [ACK] Seq=1380 Ack=13078 Win=91776 Len=0 TSval=1074711586 TSecr=1651607414
   30   0.147812   172.26.0.2 → 172.26.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.148080   172.26.0.1 → 172.26.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.148385   172.26.0.2 → 172.26.0.1   TCP 74 37896 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1074711590 TSecr=0 WS=128
   33   0.148405   172.26.0.1 → 172.26.0.2   TCP 74 80 → 37896 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1651607418 TSecr=1074711590 WS=128
   34   0.148424   172.26.0.2 → 172.26.0.1   TCP 66 37896 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=1074711590 TSecr=1651607418
   35   0.148736   172.26.0.2 → 172.26.0.1   TCP 74 37906 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1074711591 TSecr=0 WS=128
   36   0.148751   172.26.0.1 → 172.26.0.2   TCP 74 80 → 37906 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1651607419 TSecr=1074711591 WS=128
   37   0.148766   172.26.0.2 → 172.26.0.1   TCP 66 37906 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=1074711591 TSecr=1651607419
   38   0.148978   172.26.0.2 → 172.26.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.149258   172.26.0.1 → 172.26.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.149282   172.26.0.2 → 172.26.0.1   TCP 66 37870 → 80 [ACK] Seq=1193 Ack=2749 Win=71296 Len=0 TSval=1074711591 TSecr=1651607419
… 167 more
```

</details>

## Mechanism: Cross-site scripting against DVWA through Selenium

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: reflected payload in the name parameter (GET)
  V-->>A: page echoes the markup unescaped
  A->>V: stored payload in the guestbook (POST)
  A->>V: DOM payload in the default parameter (GET)
```

At level low DVWA writes the name parameter (xss_r) and the guestbook fields (xss_s) into the page without escaping, and the xss_d page writes the default parameter into the document from JavaScript. An attacker sends HTML markup that runs script: a script tag, a tag with an on-event handler, or a javascript: URL. A detector looks for that markup in the decoded URI or form body.

### In this trace

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: 8 x GET /vulnerabilities/xss_r/?name=<script>.. / onerror / javascript:
  A->>V: 4 x POST /vulnerabilities/xss_s/ txtName, mtxMessage with markup
  A->>V: 3 x GET /vulnerabilities/xss_d/?default=<script>..
  A->>V: 1 x GET xss_r with %253Cscript (double-encoded)
```

### References

- [DVWA xss_r low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_r/source/low.php) - reflected sink
- [DVWA xss_s low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_s/source/low.php) - stored sink
- [DVWA xss_d index.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/xss_d/index.php) - DOM sink
- [MITRE ATT&CK T1059.007](https://attack.mitre.org/techniques/T1059/007/) - JavaScript
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) - Exploit Public-Facing Application
- [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) - Cross-Site Scripting (XSS)
- [CAPEC-591](https://capec.mitre.org/data/definitions/591.html) - Reflected XSS
- [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) - Stored XSS

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/vulnerabilities/xss_r/?name=\" && (http.request.uri contains \"%3Cscript\" || http.request.uri contains \"%3CScRiPt\")", "min": 3, "claim": "reflected script tags"},
  {"filter": "http.request.uri contains \"/vulnerabilities/xss_r/?name=\" && (http.request.uri contains \"onerror\" || http.request.uri contains \"onload\" || http.request.uri contains \"javascript\")", "min": 4, "claim": "reflected handlers and javascript: URLs"},
  {"filter": "http.request.method == \"POST\" && http.request.uri == \"/vulnerabilities/xss_s/\" && urlencoded-form.value contains \"<\"", "min": 4, "claim": "stored payloads"},
  {"filter": "http.request.uri contains \"/vulnerabilities/xss_d/?default=\" && http.request.uri contains \"%3C\"", "min": 3, "claim": "DOM payloads"},
  {"filter": "http.request.uri contains \"%253Cscript\"", "min": 1, "claim": "double-encoded try"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 207 frames (1..30000)
- PASS 'http.request.uri contains "/vulnerabilities/xss_r/?name=" && (http.request.uri contains "%3Cscript" || http.request.uri contains "%3CScRiPt")' matches 3 frame(s), expected 3..∞ [claim: reflected script tags]
- PASS 'http.request.uri contains "/vulnerabilities/xss_r/?name=" && (http.request.uri contains "onerror" || http.request.uri contains "onload" || http.request.uri contains "javascript")' matches 5 frame(s), expected 4..∞ [claim: reflected handlers and javascript: URLs]
- PASS 'http.request.method == "POST" && http.request.uri == "/vulnerabilities/xss_s/" && urlencoded-form.value contains "<"' matches 4 frame(s), expected 4..∞ [claim: stored payloads]
- PASS 'http.request.uri contains "/vulnerabilities/xss_d/?default=" && http.request.uri contains "%3C"' matches 3 frame(s), expected 3..∞ [claim: DOM payloads]
- PASS 'http.request.uri contains "%253Cscript"' matches 1 frame(s), expected 1..∞ [claim: double-encoded try]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - DVWA is runnable and Selenium + Chromium give the real browser encoding of typed payloads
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
| `cyberlab-1093010-dvwa-xss-generator:latest` | `sha256:8221372e1c27` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `aeadd7d0f65ac866…` | same |
| [`gen/dvwa_selenium.py`](../gen/dvwa_selenium.py) | `21be155457f64255…` | same |
| [`gen/run.py`](../gen/run.py) | `cc870e820cdefa8f…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093010.dvwa_xss`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
