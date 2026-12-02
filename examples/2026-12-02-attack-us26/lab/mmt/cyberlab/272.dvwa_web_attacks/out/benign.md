# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:39:06Z; regenerate with: cyberlab doc <lab> benign.pcap -->

16 normal DVWA requests: names, a guestbook entry with ; and <3, simple bold markup, ping of 127.0.0.1 and a LAN address, include.php, one failed and one good login, one brute-page login, a CSRF password change, searches with & ; | and the word echo; rules 272-275 stay silent.

| | |
|---|---|
| Mission | web application attacks against DVWA (XSS, command injection, file inclusion, login brute force), and normal DVWA use to the same server, for MMT rules 272 to 275 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `272.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:39:04Z |
| Frames | 172 (ether, pcap) |
| Duration | 7.623288 seconds (first packet 2026-12-02 20:38:52.174755 UTC) |
| Size | 24417 bytes |
| SHA-256 | `10bb3b30c7af84fa532d16fbe84a205ff0d0f3e6c45aae4693df3ece3bf3e4a7` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "86 frames" --> n1
  n1 -- "86 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `a6:1e:5f:ed:89:36` | `generator` (`python:3.12-slim`) | 86 | 86 | Docker, while the lab ran |
| Server | `172.22.0.1` | `1e:a4:c9:96:83:3b` | `victim` (`nginx:1.27-alpine`) | 86 | 86 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 172 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 52840 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /dvwa/index.php HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.202 s TCP 52844 → 80 [SYN]
  p0->>p1: [14] 0.202 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=Alice HTTP/1.1
  p1-->>p0: [16] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.404 s TCP 52850 → 80 [SYN]
  p0->>p1: [24] 0.404 s HTTP GET /dvwa/vulnerabilities/xss_r/?name=Bob+#37;26+Carol…
  p1-->>p0: [26] 0.404 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.605 s TCP 52866 → 80 [SYN]
  p0->>p1: [34] 0.606 s TCP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1
  p0->>p1: [36] 0.606 s HTTP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1  (applic…
  p1-->>p0: [38] 0.606 s HTTP HTTP/1.1 200 OK
  p0->>p1: [43] 0.807 s TCP 52880 → 80 [SYN]
  p0->>p1: [46] 0.807 s TCP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1
  p0->>p1: [48] 0.807 s HTTP POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1  (applic…
  p1-->>p0: [50] 0.807 s HTTP HTTP/1.1 200 OK
  p0->>p1: [55] 1.008 s TCP 50026 → 80 [SYN]
  p0->>p1: [58] 1.008 s TCP POST /dvwa/vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [60] 1.008 s HTTP POST /dvwa/vulnerabilities/exec/ HTTP/1.1  (applica…
  p1-->>p0: [62] 1.008 s HTTP HTTP/1.1 200 OK
  p0->>p1: [67] 1.210 s TCP 50030 → 80 [SYN]
  p0->>p1: [70] 1.210 s TCP POST /dvwa/vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [72] 1.210 s HTTP POST /dvwa/vulnerabilities/exec/ HTTP/1.1  (applica…
  p1-->>p0: [74] 1.210 s HTTP HTTP/1.1 200 OK
  p0->>p1: [79] 1.411 s TCP 50042 → 80 [SYN]
  p0->>p1: [82] 1.412 s HTTP GET /dvwa/vulnerabilities/fi/?page=include.php HTTP…
  p1-->>p0: [84] 1.412 s HTTP HTTP/1.1 200 OK
  p0->>p1: [89] 1.613 s TCP 50046 → 80 [SYN]
  p0->>p1: [92] 1.613 s HTTP GET /dvwa/vulnerabilities/fi/?page=file1.php HTTP/1…
  Note over p0,p1: 142 more frame(s) not drawn, 118 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5"]
  y-axis "frames"
  bar [30, 24, 34, 20, 32, 0, 0, 0, 0, 0, 12, 0, 0, 0, 10, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 140
  "HTTP" : 32
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:172 bytes:21641
  ip                                     frames:172 bytes:21641
    tcp                                  frames:172 bytes:21641
      http                               frames:32 bytes:9243
        data                             frames:16 bytes:3600
        urlencoded-form                  frames:6 bytes:682
          tcp.segments                   frames:6 bytes:682
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                86 8348 bytes      86 13 kB         172 21 kB         0.000000000         7.6233
```

Packets (first 40 of 172) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 52840 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760977573 TSecr=0 WS=128
    2   0.000026   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52840 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077314212 TSecr=2760977573 WS=128
    3   0.000047   172.22.0.2 → 172.22.0.1   TCP 66 52840 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760977573 TSecr=4077314212
    4   0.000110   172.22.0.2 → 172.22.0.1   HTTP 463 GET /dvwa/index.php HTTP/1.1 
    5   0.000118   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52840 [ACK] Seq=1 Ack=398 Win=64768 Len=0 TSval=4077314212 TSecr=2760977573
    6   0.000269   172.22.0.1 → 172.22.0.2   HTTP 225 HTTP/1.1 200 OK 
    7   0.000294   172.22.0.2 → 172.22.0.1   TCP 66 52840 → 80 [ACK] Seq=398 Ack=160 Win=64128 Len=0 TSval=2760977573 TSecr=4077314212
    8   0.000334   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52840 [FIN, ACK] Seq=160 Ack=398 Win=64768 Len=0 TSval=4077314212 TSecr=2760977573
    9   0.000590   172.22.0.2 → 172.22.0.1   TCP 66 52840 → 80 [FIN, ACK] Seq=398 Ack=161 Win=64128 Len=0 TSval=2760977573 TSecr=4077314212
   10   0.000604   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52840 [ACK] Seq=161 Ack=399 Win=64768 Len=0 TSval=4077314212 TSecr=2760977573
   11   0.201843   172.22.0.2 → 172.22.0.1   TCP 74 52844 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760977775 TSecr=0 WS=128
   12   0.201880   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52844 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077314414 TSecr=2760977775 WS=128
   13   0.201911   172.22.0.2 → 172.22.0.1   TCP 66 52844 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760977775 TSecr=4077314414
   14   0.201980   172.22.0.2 → 172.22.0.1   HTTP 500 GET /dvwa/vulnerabilities/xss_r/?name=Alice HTTP/1.1 
   15   0.201989   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52844 [ACK] Seq=1 Ack=435 Win=64768 Len=0 TSval=4077314414 TSecr=2760977775
   16   0.202186   172.22.0.1 → 172.22.0.2   HTTP 225 HTTP/1.1 200 OK 
   17   0.202210   172.22.0.2 → 172.22.0.1   TCP 66 52844 → 80 [ACK] Seq=435 Ack=160 Win=64128 Len=0 TSval=2760977775 TSecr=4077314414
   18   0.202257   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52844 [FIN, ACK] Seq=160 Ack=435 Win=64768 Len=0 TSval=4077314414 TSecr=2760977775
   19   0.202567   172.22.0.2 → 172.22.0.1   TCP 66 52844 → 80 [FIN, ACK] Seq=435 Ack=161 Win=64128 Len=0 TSval=2760977775 TSecr=4077314414
   20   0.202583   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52844 [ACK] Seq=161 Ack=436 Win=64768 Len=0 TSval=4077314414 TSecr=2760977775
   21   0.403712   172.22.0.2 → 172.22.0.1   TCP 74 52850 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760977977 TSecr=0 WS=128
   22   0.403748   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52850 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077314616 TSecr=2760977977 WS=128
   23   0.403777   172.22.0.2 → 172.22.0.1   TCP 66 52850 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760977977 TSecr=4077314616
   24   0.403843   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/vulnerabilities/xss_r/?name=Bob+%26+Carol HTTP/1.1 
   25   0.403852   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52850 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4077314616 TSecr=2760977977
   26   0.404055   172.22.0.1 → 172.22.0.2   HTTP 225 HTTP/1.1 200 OK 
   27   0.404077   172.22.0.2 → 172.22.0.1   TCP 66 52850 → 80 [ACK] Seq=443 Ack=160 Win=64128 Len=0 TSval=2760977977 TSecr=4077314616
   28   0.404121   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52850 [FIN, ACK] Seq=160 Ack=443 Win=64768 Len=0 TSval=4077314616 TSecr=2760977977
   29   0.404389   172.22.0.2 → 172.22.0.1   TCP 66 52850 → 80 [FIN, ACK] Seq=443 Ack=161 Win=64128 Len=0 TSval=2760977977 TSecr=4077314616
   30   0.404407   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52850 [ACK] Seq=161 Ack=444 Win=64768 Len=0 TSval=4077314616 TSecr=2760977977
   31   0.605443   172.22.0.2 → 172.22.0.1   TCP 74 52866 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760978178 TSecr=0 WS=128
   32   0.605476   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52866 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077314817 TSecr=2760978178 WS=128
   33   0.605501   172.22.0.2 → 172.22.0.1   TCP 66 52866 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760978178 TSecr=4077314817
   34   0.605563   172.22.0.2 → 172.22.0.1   TCP 559 POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1  [TCP segment of a reassembled PDU]
   35   0.605572   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52866 [ACK] Seq=1 Ack=494 Win=64768 Len=0 TSval=4077314817 TSecr=2760978178
   36   0.605606   172.22.0.2 → 172.22.0.1   HTTP 138 POST /dvwa/vulnerabilities/xss_s/ HTTP/1.1  (application/x-www-form-urlencoded)
   37   0.605613   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52866 [ACK] Seq=1 Ack=566 Win=64768 Len=0 TSval=4077314817 TSecr=2760978178
   38   0.605760   172.22.0.1 → 172.22.0.2   HTTP 225 HTTP/1.1 200 OK 
   39   0.605784   172.22.0.2 → 172.22.0.1   TCP 66 52866 → 80 [ACK] Seq=566 Ack=160 Win=64128 Len=0 TSval=2760978179 TSecr=4077314818
   40   0.605805   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52866 [FIN, ACK] Seq=160 Ack=566 Win=64768 Len=0 TSval=4077314818 TSecr=2760978179
… 132 more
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
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 16 requests
    C->>S: names, guestbook text, ping of a normal address, include.php, searches
  end
  C->>S: one failed login, then the good login, 2-3 s apart
```

Expected verdicts: rules 272 to 275 stay silent (3 password submissions in the trace). Real capture.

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
  {"filter": "http.request", "min": 16},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"password=\" || http.file_data contains \"password=\"", "max": 9, "window": 60, "claim": "under 10 password submissions in any 60 s"},
  {"filter": "http.request.uri contains \"%3Cscript\" || http.request.uri contains \"etc%2Fpasswd\"", "max": 0, "claim": "no script tag and no system file"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 172 frames (1..10000)
- PASS 'http.request' matches 16 frame(s), expected 16..∞
- PASS 'http' matches 32 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "password=" || http.file_data contains "password="' matches 3 frame(s), at most 3 in any 60 s window, expected 0..9 in 60 s [claim: under 10 password submissions in any 60 s]
- PASS 'http.request.uri contains "%3Cscript" || http.request.uri contains "etc%2Fpasswd"' matches 0 frame(s), expected 0..0 [claim: no script tag and no system file]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rule 275 counts requests in a 60 s window, so it needs real pacing; the other rules need real request framing
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/web_client.py victim /lab/payloads/benign.jsonl` |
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

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
xss-r-name: 200
xss-r-ampersand: 200
xss-s-normal: 200
xss-s-bold: 200
exec-localhost: 200
exec-lan: 200
fi-include: 200
fi-file1: 200
search-cat-toys: 200
search-semicolon: 200
search-echo: 200
login-wrong: 200
login-ok: 200
brute-page-once: 200
csrf-change: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`272.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
