# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:38:21Z; regenerate with: cyberlab doc <lab> attack.pcap -->

10 XSS (reflected, DOM, stored; script tags, case and nesting bypasses, event handlers, javascript: URL), 8 command injection (; | || && backtick $()), 8 file inclusion (traversal, medium bypass, absolute path, php://filter, file://, double encoding, Windows path, data://); rules 272, 273, 274 fire on their own variants.

| | |
|---|---|
| Mission | web application attacks against DVWA (XSS, command injection, file inclusion, login brute force), and normal DVWA use to the same server, for MMT rules 272 to 275 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `272.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:38:19Z |
| Frames | 280 (ether, pcap) |
| Duration | 5.034438 seconds (first packet 2026-12-02 20:38:08.783549 UTC) |
| Size | 40402 bytes |
| SHA-256 | `4f729345e8202882ebcb803fc5324aa6e5c1d3b7a1303a4b70c277e17f21cec4` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.24.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.24.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.24.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.24.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "140 frames" --> n1
  n1 -- "140 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `d6:ac:91:35:60:4f` | `generator` (`python:3.12-slim`) | 140 | 140 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `16:37:1d:c8:a2:04` | `victim` (`nginx:1.27-alpine`) | 140 | 140 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services |
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting |
| Attack pattern (CAPEC) | [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) | OS Command Injection |
| Attack pattern (CAPEC) | [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) | Path Traversal |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA source (https://github.com/digininja/DVWA: vulnerabilities/xss_r, xss_d, xss_s, exec, fi, brute; low.php and medium.php parameters and filters) and OWASP attack pages (XSS, Command Injection, Path Traversal) → the generator sends each module's documented attack forms, including the medium-level filter bypasses, in DVWA's own parameters, and a brute force of 25 common passwords one every 0.4 s like a Selenium loop. Departure: a static nginx stands in for DVWA (it answers 200 and runs nothing); no command, file read or script runs

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80 (cleartext)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 272, 273, 274 (attack.pcap) and 275 (attack-brute.pcap), probe_attrs.sh on tcp.p_payload
- **Mission scope:** DVWA web application attacks other than SQL injection, sent in HTTP parameters to a DVWA-shaped web server, for mmt-security rules (issue #91, T1210)
- **Requested:** 2026-12-02: issue #91 T1210 web-attack rules 272-275 need DVWA attack traces → attack.pcap, attack-brute.pcap, benign.pcap

### Exchange

30 of 280 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 35592 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Cscript#37;3Eal…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 35608 → 80 [SYN]
  p0->>p1: [14] 0.202 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3CSCRIPT#37;3Ea…
  p1-->>p0: [16] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.403 s TCP 35614 → 80 [SYN]
  p0->>p1: [24] 0.403 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Cscr#37;3Cscri…
  p1-->>p0: [26] 0.403 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.604 s TCP 35630 → 80 [SYN]
  p0->>p1: [34] 0.604 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Cimg+src#37;3D…
  p1-->>p0: [36] 0.605 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.806 s TCP 35636 → 80 [SYN]
  p0->>p1: [44] 0.806 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Csvg#37;2Fonlo…
  p1-->>p0: [46] 0.806 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.007 s TCP 35638 → 80 [SYN]
  p0->>p1: [54] 1.008 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Cbody+onloa…
  p1-->>p0: [56] 1.008 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.209 s TCP 35654 → 80 [SYN]
  p0->>p1: [64] 1.209 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=#37;3Ca+href#37;3D#37;…
  p1-->>p0: [66] 1.209 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.410 s TCP 35662 → 80 [SYN]
  p0->>p1: [74] 1.410 s HTTP GET /dvwa/vulnerabilities/xss_d/?default=English#37;3C…
  p1-->>p0: [76] 1.411 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 1.612 s TCP 35672 → 80 [SYN]
  p0->>p1: [84] 1.612 s TCP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1
  p0->>p1: [86] 1.612 s HTTP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1  (applic…
  p1-->>p0: [88] 1.612 s HTTP HTTP/1.1 200 OK
  p0->>p1: [93] 1.813 s TCP 35686 → 80 [SYN]
  p0->>p1: [96] 1.813 s TCP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1
  Note over p0,p1: 250 more frame(s) not drawn, 192 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [10, 10, 10, 10, 10, 10, 10, 10, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 10, 10, 10, 10, 10, 10, 10, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 228
  "HTTP" : 52
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:280 bytes:35898
  ip                                     frames:280 bytes:35898
    tcp                                  frames:280 bytes:35898
      http                               frames:52 bytes:15520
        data                             frames:26 bytes:5850
        urlencoded-form                  frames:10 bytes:1115
          tcp.segments                   frames:10 bytes:1115
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1               140 13 kB         140 22 kB         280 35 kB         0.000000000         5.0344
```

Packets (first 40 of 280) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 35592 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195327380 TSecr=0 WS=128
    2   0.000024   172.24.0.1 → 172.24.0.2   TCP 74 80 → 35592 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135913836 TSecr=3195327380 WS=128
    3   0.000045   172.24.0.2 → 172.24.0.1   TCP 66 35592 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195327380 TSecr=135913836
    4   0.000106   172.24.0.2 → 172.24.0.1   HTTP 548 GET /dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E HTTP/1.1 
    5   0.000116   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35592 [ACK] Seq=1 Ack=483 Win=64768 Len=0 TSval=135913836 TSecr=3195327380
    6   0.000205   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
    7   0.000228   172.24.0.2 → 172.24.0.1   TCP 66 35592 → 80 [ACK] Seq=483 Ack=160 Win=64128 Len=0 TSval=3195327380 TSecr=135913836
    8   0.000265   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35592 [FIN, ACK] Seq=160 Ack=483 Win=64768 Len=0 TSval=135913836 TSecr=3195327380
    9   0.000495   172.24.0.2 → 172.24.0.1   TCP 66 35592 → 80 [FIN, ACK] Seq=483 Ack=161 Win=64128 Len=0 TSval=3195327380 TSecr=135913836
   10   0.000511   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35592 [ACK] Seq=161 Ack=484 Win=64768 Len=0 TSval=135913836 TSecr=3195327380
   11   0.201445   172.24.0.2 → 172.24.0.1   TCP 74 35608 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195327581 TSecr=0 WS=128
   12   0.201481   172.24.0.1 → 172.24.0.2   TCP 74 80 → 35608 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135914037 TSecr=3195327581 WS=128
   13   0.201510   172.24.0.2 → 172.24.0.1   TCP 66 35608 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195327581 TSecr=135914037
   14   0.201574   172.24.0.2 → 172.24.0.1   HTTP 534 GET /dvwa/vulnerabilities/xss_r/?name=%3CSCRIPT%3Ealert%281%29%3C%2FSCRIPT%3E HTTP/1.1 
   15   0.201584   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35608 [ACK] Seq=1 Ack=469 Win=64768 Len=0 TSval=135914037 TSecr=3195327581
   16   0.201720   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   17   0.201752   172.24.0.2 → 172.24.0.1   TCP 66 35608 → 80 [ACK] Seq=469 Ack=160 Win=64128 Len=0 TSval=3195327581 TSecr=135914037
   18   0.201799   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35608 [FIN, ACK] Seq=160 Ack=469 Win=64768 Len=0 TSval=135914037 TSecr=3195327581
   19   0.202131   172.24.0.2 → 172.24.0.1   TCP 66 35608 → 80 [FIN, ACK] Seq=469 Ack=161 Win=64128 Len=0 TSval=3195327582 TSecr=135914037
   20   0.202148   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35608 [ACK] Seq=161 Ack=470 Win=64768 Len=0 TSval=135914038 TSecr=3195327582
   21   0.402914   172.24.0.2 → 172.24.0.1   TCP 74 35614 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195327783 TSecr=0 WS=128
   22   0.402942   172.24.0.1 → 172.24.0.2   TCP 74 80 → 35614 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135914239 TSecr=3195327783 WS=128
   23   0.402968   172.24.0.2 → 172.24.0.1   TCP 66 35614 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195327783 TSecr=135914239
   24   0.403026   172.24.0.2 → 172.24.0.1   HTTP 546 GET /dvwa/vulnerabilities/xss_r/?name=%3Cscr%3Cscript%3Eipt%3Ealert%281%29%3C%2Fscript%3E HTTP/1.1 
   25   0.403040   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35614 [ACK] Seq=1 Ack=481 Win=64768 Len=0 TSval=135914239 TSecr=3195327783
   26   0.403163   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   27   0.403195   172.24.0.2 → 172.24.0.1   TCP 66 35614 → 80 [ACK] Seq=481 Ack=160 Win=64128 Len=0 TSval=3195327783 TSecr=135914239
   28   0.403237   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35614 [FIN, ACK] Seq=160 Ack=481 Win=64768 Len=0 TSval=135914239 TSecr=3195327783
   29   0.403497   172.24.0.2 → 172.24.0.1   TCP 66 35614 → 80 [FIN, ACK] Seq=481 Ack=161 Win=64128 Len=0 TSval=3195327783 TSecr=135914239
   30   0.403515   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35614 [ACK] Seq=161 Ack=482 Win=64768 Len=0 TSval=135914239 TSecr=3195327783
   31   0.604309   172.24.0.2 → 172.24.0.1   TCP 74 35630 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195327984 TSecr=0 WS=128
   32   0.604340   172.24.0.1 → 172.24.0.2   TCP 74 80 → 35630 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135914440 TSecr=3195327984 WS=128
   33   0.604364   172.24.0.2 → 172.24.0.1   TCP 66 35630 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195327984 TSecr=135914440
   34   0.604420   172.24.0.2 → 172.24.0.1   HTTP 535 GET /dvwa/vulnerabilities/xss_r/?name=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E HTTP/1.1 
   35   0.604427   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35630 [ACK] Seq=1 Ack=470 Win=64768 Len=0 TSval=135914440 TSecr=3195327984
   36   0.604716   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   37   0.604739   172.24.0.2 → 172.24.0.1   TCP 66 35630 → 80 [ACK] Seq=470 Ack=160 Win=64128 Len=0 TSval=3195327984 TSecr=135914440
   38   0.604774   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35630 [FIN, ACK] Seq=160 Ack=470 Win=64768 Len=0 TSval=135914440 TSecr=3195327984
   39   0.605055   172.24.0.2 → 172.24.0.1   TCP 66 35630 → 80 [FIN, ACK] Seq=470 Ack=161 Win=64128 Len=0 TSval=3195327985 TSecr=135914440
   40   0.605070   172.24.0.1 → 172.24.0.2   TCP 66 80 → 35630 [ACK] Seq=161 Ack=471 Win=64768 Len=0 TSval=135914441 TSecr=3195327985
… 240 more
```

</details>

## Mechanism: Web application attacks against DVWA: XSS, command injection, file inclusion, login brute force (T1210)

**Who is who:** the attacker (or client) is the lab's `generator` service, running web_client.py with Firefox 57 headers and a DVWA session cookie, one TCP connection per request; the victim (or server) is the `victim` service, a static nginx 1.27 standing in for DVWA that answers 200 to every request and runs nothing. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, browser-like client)
  participant V as Victim (nginx standing in for DVWA)
  loop one request per connection
    A->>V: GET or POST to a DVWA page, the attack in a parameter
    V->>A: 200 ok
  end
```

Each DVWA module trusts one parameter: xss_r reflects `name`, xss_s stores `txtName` and `mtxMessage`, exec passes `ip` to a shell after ping, fi includes the file named by `page`, and brute checks `username` and `password` with no lockout. The attacker (in the dataset, driven by a Selenium framework, so the headers are a real browser's) puts the attack into that parameter. What a detector keys on: script markup (rule 272), a shell separator followed by a command (rule 273), traversal, system files or stream wrappers (rule 274) in the decoded request line or body, and many password submissions from one client in a minute (rule 275). This lab sends each module's documented attack forms, including the medium-level filter bypasses, to a static nginx: the request bytes and pacing are real, nothing runs.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 XSS requests to xss_r, xss_d and xss_s
    A->>V: script tag, event handler or javascript URL in name or message
  end
  loop 8 command injection requests to exec
    A->>V: ip with a separator and a command
  end
  loop 8 file inclusion requests to fi
    A->>V: page with traversal, a system file or a stream wrapper
  end
```

Expected verdicts: rule 272 fires on the XSS requests, 273 on the command injection requests, 274 on the file inclusion requests (and on the one command injection that reads /etc/passwd). Real capture.

### References

- [OWASP: Cross Site Scripting](https://owasp.org/www-community/attacks/xss/) — reflected and stored XSS vectors
- [OWASP: Command Injection](https://owasp.org/www-community/attacks/Command_Injection) — shell separators
- [OWASP: Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal) — ../ sequences and encodings
- [DVWA vulnerabilities](https://github.com/digininja/DVWA/tree/master/vulnerabilities) — xss_r, xss_d, xss_s, exec, fi and brute sources
- [MITRE ATT&CK T1210 Exploitation of Remote Services](https://attack.mitre.org/techniques/T1210/) — the technique
- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique
- [MITRE ATT&CK T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — brute force
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html) — attack pattern
- [CAPEC-88 OS Command Injection](https://capec.mitre.org/data/definitions/88.html) — attack pattern
- [CAPEC-126 Path Traversal](https://capec.mitre.org/data/definitions/126.html) — attack pattern
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — attack pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 26, "claim": "26 attack requests"},
  {"filter": "http.request.uri contains \"xss_\" || (http.request.method == \"POST\" && http.request.uri contains \"xss_s\")", "min": 10, "claim": "10 XSS variants (reflected, DOM, stored)"},
  {"filter": "http.request.uri contains \"/exec/\"", "min": 8, "claim": "8 command injection variants"},
  {"filter": "http.request.uri contains \"/fi/\"", "min": 8, "claim": "8 file inclusion variants"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 280 frames (1..10000)
- PASS 'http.request' matches 26 frame(s), expected 26..∞ [claim: 26 attack requests]
- PASS 'http.request.uri contains "xss_" || (http.request.method == "POST" && http.request.uri contains "xss_s")' matches 10 frame(s), expected 10..∞ [claim: 10 XSS variants (reflected, DOM, stored)]
- PASS 'http.request.uri contains "/exec/"' matches 8 frame(s), expected 8..∞ [claim: 8 command injection variants]
- PASS 'http.request.uri contains "/fi/"' matches 8 frame(s), expected 8..∞ [claim: 8 file inclusion variants]
- PASS 'http' matches 52 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — rule 275 counts requests in a 60 s window, so it needs real pacing; the other rules need real request framing
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/web_client.py victim /lab/payloads/attack.jsonl` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `5378b1f72a72d5eb…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |
| [`web_client.py`](../web_client.py) | `15cefd7008a0130d…` | same |
| [`payloads/attack-brute.jsonl`](../payloads/attack-brute.jsonl) | `685c7abbfb57330c…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `37676a6e120acd6c…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `eb65178fbdc84f95…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
cmdi-pipe: 200
cmdi-double-pipe: 200
cmdi-and: 200
cmdi-pipe-ls: 200
cmdi-hostname: 200
cmdi-backtick: 200
cmdi-subshell: 200
fi-traversal: 200
fi-medium-bypass: 200
fi-absolute: 200
fi-php-filter: 200
fi-file-url: 200
fi-double-encoded: 200
fi-windows: 200
fi-data-wrapper: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`272.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
