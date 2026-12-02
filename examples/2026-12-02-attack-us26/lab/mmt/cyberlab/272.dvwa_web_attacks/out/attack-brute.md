# attack-brute.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:38:45Z; regenerate with: cyberlab doc <lab> attack-brute.pcap -->

25 GET vulnerabilities/brute/?username=admin&password=<guess>&Login=Login, 0.4 s apart; rule 275: 10 password submissions from one source within 60 s, fires.

| | |
|---|---|
| Mission | web application attacks against DVWA (XSS, command injection, file inclusion, login brute force), and normal DVWA use to the same server, for MMT rules 272 to 275 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `272.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:38:43Z |
| Frames | 250 (ether, pcap) |
| Duration | 9.635779 seconds (first packet 2026-12-02 20:38:27.943753 UTC) |
| Size | 36569 bytes |
| SHA-256 | `0cb31f5048b59dc0164b8caaec2b36efc5181df257e6d01edcb773c9943a8426` |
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
  n0 -- "125 frames" --> n1
  n1 -- "125 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `7e:a7:31:b9:67:1a` | `generator` (`python:3.12-slim`) | 125 | 125 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `3e:5e:f1:ee:70:bc` | `victim` (`nginx:1.27-alpine`) | 125 | 125 | Docker, while the lab ran |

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

30 of 250 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 38192 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pass…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.402 s TCP 38206 → 80 [SYN]
  p0->>p1: [14] 0.402 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [16] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.803 s TCP 38212 → 80 [SYN]
  p0->>p1: [24] 0.803 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [26] 0.803 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 1.204 s TCP 38228 → 80 [SYN]
  p0->>p1: [34] 1.204 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [36] 1.204 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 1.606 s TCP 38242 → 80 [SYN]
  p0->>p1: [44] 1.606 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [46] 1.606 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 2.007 s TCP 38246 → 80 [SYN]
  p0->>p1: [54] 2.007 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [56] 2.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 2.408 s TCP 38252 → 80 [SYN]
  p0->>p1: [64] 2.409 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [66] 2.409 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 2.810 s TCP 38256 → 80 [SYN]
  p0->>p1: [74] 2.810 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [76] 2.810 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 3.211 s TCP 38260 → 80 [SYN]
  p0->>p1: [84] 3.212 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [86] 3.212 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 3.613 s TCP 38272 → 80 [SYN]
  p0->>p1: [94] 3.613 s HTTP GET /dvwa/vulnerabilities/brute/?username=admin#amp;pas…
  p1-->>p0: [96] 3.613 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 220 more frame(s) not drawn, 175 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5"]
  y-axis "frames"
  bar [20, 10, 10, 10, 20, 10, 10, 10, 20, 10, 10, 10, 20, 10, 10, 10, 20, 10, 10, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 200
  "HTTP" : 50
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:250 bytes:32545
  ip                                     frames:250 bytes:32545
    tcp                                  frames:250 bytes:32545
      http                               frames:50 bytes:18945
        data                             frames:25 bytes:5625
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1               125 12 kB         125 20 kB         250 32 kB         0.000000000         9.6358
```

Packets (first 40 of 250) (`tshark -n -r attack-brute.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 38192 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195346540 TSecr=0 WS=128
    2   0.000027   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135932996 TSecr=3195346540 WS=128
    3   0.000053   172.24.0.2 → 172.24.0.1   TCP 66 38192 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195346540 TSecr=135932996
    4   0.000136   172.24.0.2 → 172.24.0.1   HTTP 532 GET /dvwa/vulnerabilities/brute/?username=admin&password=123456&Login=Login HTTP/1.1 
    5   0.000147   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38192 [ACK] Seq=1 Ack=467 Win=64768 Len=0 TSval=135932996 TSecr=3195346540
    6   0.000269   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
    7   0.000296   172.24.0.2 → 172.24.0.1   TCP 66 38192 → 80 [ACK] Seq=467 Ack=160 Win=64128 Len=0 TSval=3195346540 TSecr=135932996
    8   0.000343   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38192 [FIN, ACK] Seq=160 Ack=467 Win=64768 Len=0 TSval=135932996 TSecr=3195346540
    9   0.000649   172.24.0.2 → 172.24.0.1   TCP 66 38192 → 80 [FIN, ACK] Seq=467 Ack=161 Win=64128 Len=0 TSval=3195346540 TSecr=135932996
   10   0.000677   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38192 [ACK] Seq=161 Ack=468 Win=64768 Len=0 TSval=135932996 TSecr=3195346540
   11   0.401609   172.24.0.2 → 172.24.0.1   TCP 74 38206 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195346941 TSecr=0 WS=128
   12   0.401636   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38206 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135933397 TSecr=3195346941 WS=128
   13   0.401658   172.24.0.2 → 172.24.0.1   TCP 66 38206 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195346941 TSecr=135933397
   14   0.401733   172.24.0.2 → 172.24.0.1   HTTP 534 GET /dvwa/vulnerabilities/brute/?username=admin&password=password&Login=Login HTTP/1.1 
   15   0.401743   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38206 [ACK] Seq=1 Ack=469 Win=64768 Len=0 TSval=135933398 TSecr=3195346942
   16   0.401857   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   17   0.401882   172.24.0.2 → 172.24.0.1   TCP 66 38206 → 80 [ACK] Seq=469 Ack=160 Win=64128 Len=0 TSval=3195346942 TSecr=135933398
   18   0.401922   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38206 [FIN, ACK] Seq=160 Ack=469 Win=64768 Len=0 TSval=135933398 TSecr=3195346942
   19   0.402148   172.24.0.2 → 172.24.0.1   TCP 66 38206 → 80 [FIN, ACK] Seq=469 Ack=161 Win=64128 Len=0 TSval=3195346942 TSecr=135933398
   20   0.402163   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38206 [ACK] Seq=161 Ack=470 Win=64768 Len=0 TSval=135933398 TSecr=3195346942
   21   0.802881   172.24.0.2 → 172.24.0.1   TCP 74 38212 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195347343 TSecr=0 WS=128
   22   0.802907   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38212 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135933799 TSecr=3195347343 WS=128
   23   0.802933   172.24.0.2 → 172.24.0.1   TCP 66 38212 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195347343 TSecr=135933799
   24   0.802987   172.24.0.2 → 172.24.0.1   HTTP 534 GET /dvwa/vulnerabilities/brute/?username=admin&password=12345678&Login=Login HTTP/1.1 
   25   0.802997   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38212 [ACK] Seq=1 Ack=469 Win=64768 Len=0 TSval=135933799 TSecr=3195347343
   26   0.803122   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   27   0.803148   172.24.0.2 → 172.24.0.1   TCP 66 38212 → 80 [ACK] Seq=469 Ack=160 Win=64128 Len=0 TSval=3195347343 TSecr=135933799
   28   0.803193   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38212 [FIN, ACK] Seq=160 Ack=469 Win=64768 Len=0 TSval=135933799 TSecr=3195347343
   29   0.803379   172.24.0.2 → 172.24.0.1   TCP 66 38212 → 80 [FIN, ACK] Seq=469 Ack=161 Win=64128 Len=0 TSval=3195347343 TSecr=135933799
   30   0.803397   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38212 [ACK] Seq=161 Ack=470 Win=64768 Len=0 TSval=135933799 TSecr=3195347343
   31   1.204218   172.24.0.2 → 172.24.0.1   TCP 74 38228 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195347744 TSecr=0 WS=128
   32   1.204245   172.24.0.1 → 172.24.0.2   TCP 74 80 → 38228 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135934200 TSecr=3195347744 WS=128
   33   1.204266   172.24.0.2 → 172.24.0.1   TCP 66 38228 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195347744 TSecr=135934200
   34   1.204318   172.24.0.2 → 172.24.0.1   HTTP 532 GET /dvwa/vulnerabilities/brute/?username=admin&password=qwerty&Login=Login HTTP/1.1 
   35   1.204326   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38228 [ACK] Seq=1 Ack=467 Win=64768 Len=0 TSval=135934200 TSecr=3195347744
   36   1.204458   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   37   1.204481   172.24.0.2 → 172.24.0.1   TCP 66 38228 → 80 [ACK] Seq=467 Ack=160 Win=64128 Len=0 TSval=3195347744 TSecr=135934200
   38   1.204526   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38228 [FIN, ACK] Seq=160 Ack=467 Win=64768 Len=0 TSval=135934200 TSecr=3195347744
   39   1.204714   172.24.0.2 → 172.24.0.1   TCP 66 38228 → 80 [FIN, ACK] Seq=467 Ack=161 Win=64128 Len=0 TSval=3195347745 TSecr=135934200
   40   1.204727   172.24.0.1 → 172.24.0.2   TCP 66 80 → 38228 [ACK] Seq=161 Ack=468 Win=64768 Len=0 TSval=135934201 TSecr=3195347745
… 210 more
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
  loop 25 guesses, 0.4 s apart
    A->>V: GET brute with username admin and the next common password
    V->>A: 200 ok
  end
```

Expected verdict: rule 275 fires once (10 submissions within 60 s). Real capture.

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
  {"filter": "http.request.uri contains \"password=\"", "min": 25, "claim": "25 login guesses"},
  {"filter": "http.request.uri contains \"password=\"", "min": 10, "window": 60, "claim": "at least 10 guesses within 60 s (rule 275's threshold)"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 250 frames (1..10000)
- PASS 'http.request.uri contains "password="' matches 25 frame(s), expected 25..∞ [claim: 25 login guesses]
- PASS 'http.request.uri contains "password="' matches 25 frame(s), at most 25 in any 60 s window, expected 10..∞ in 60 s [claim: at least 10 guesses within 60 s (rule 275's threshold)]
- PASS 'http' matches 50 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-brute"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-brute.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-brute.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rule 275 counts requests in a 60 s window, so it needs real pacing; the other rules need real request framing
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- **Command:** `cyberlab run <lab> attack-brute`
- **Environment:** `MODE=attack-brute`, `PCAP=attack-brute`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-brute.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/web_client.py victim /lab/payloads/attack-brute.jsonl` |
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

Generator output (last 15 lines of [`attack-brute.generator.log`](attack-brute.generator.log)):

```text
brute-11: 200
brute-12: 200
brute-13: 200
brute-14: 200
brute-15: 200
brute-16: 200
brute-17: 200
brute-18: 200
brute-19: 200
brute-20: 200
brute-21: 200
brute-22: 200
brute-23: 200
brute-24: 200
brute-25: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`272.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-brute` with the copy as `<lab-dir>`. It regenerates `out/attack-brute.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
