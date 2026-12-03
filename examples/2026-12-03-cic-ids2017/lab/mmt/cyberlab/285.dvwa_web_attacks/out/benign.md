# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:09:51Z; regenerate with: cyberlab doc <lab> benign.pcap -->

A normal DVWA user: one mistyped then the right login, every module browsed, one wrong and one right password on the brute-force page, ids 1-3, names with an apostrophe and ampersand, a guestbook message with "<3" and "1=1"; rules 285-287 stay silent.

| | |
|---|---|
| Mission | DVWA web attacks driven by Selenium (login brute force, XSS, SQL injection) against a real DVWA, and a normal DVWA user, for MMT rules 285-287 |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [T1190](https://attack.mitre.org/techniques/T1190/), [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html), [CAPEC-112](https://capec.mitre.org/data/definitions/112.html), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592](https://capec.mitre.org/data/definitions/592.html), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Lab | `285.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:03:30Z |
| Frames | 204 (ether, pcap) |
| Duration | 36.651098 seconds (first packet 2026-12-03 10:02:38.610840 UTC) |
| Size | 150315 bytes |
| SHA-256 | `9b4cef7e99185a1083e7181ac332a15fb7483eca50939e78234ccd18c7c72a75` |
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
  n0 -- "129 frames" --> n1
  n1 -- "75 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `76:10:b7:c8:6b:14` | `generator` (built from `generator-image/`) | 129 | 75 | Docker, while the lab ran |
| Server | `172.22.0.1` | `da:b4:33:6f:da:d6` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 75 | 129 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing |
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application |
| ATT&CK technique | [T1059.007](https://attack.mitre.org/techniques/T1059/007/) | Command and Scripting Interpreter: JavaScript (attack.mitre.org, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing |
| Attack pattern (CAPEC) | [CAPEC-112](https://capec.mitre.org/data/definitions/112.html) | Brute Force |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting (XSS) |
| Attack pattern (CAPEC) | [CAPEC-591](https://capec.mitre.org/data/definitions/591.html) | Reflected XSS |
| Attack pattern (CAPEC) | [CAPEC-592](https://capec.mitre.org/data/definitions/592.html) | Stored XSS |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (capec.mitre.org, fetched 2026-12-03) |
| Weakness (CWE) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | — |
| Weakness (CWE) | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | — |
| Weakness (CWE) | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | (not checked) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

> Entries marked *not checked* could not be opened at their official source when the brief was written: confirm them before relying on them.

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-49 (one password guess after another for one account), CAPEC-591/592 (script in a reflected parameter or a stored guestbook entry), CAPEC-66 (SQL syntax in the id parameter); DVWA source (digininja/DVWA vulnerabilities/brute, xss_r, xss_s, xss_d, sqli, sqli_blind at security low) → a headless Chromium driven by Selenium fills and submits the real DVWA forms. Departure: none for the requests; the guess count is smaller than a 40-minute run (fast and slow pacing traced instead)

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** mmt-rule-generator (issue #90 CIC-IDS2017 benchmark, blind writer): test_rule.sh --attack/--benign for rules 285 (password guessing), 286 (XSS), 287 (SQL injection); probe_attrs.sh on tcp.p_payload http.uri
- **Mission scope:** web attacks against DVWA (Damn Vulnerable Web Application) on Apache/PHP/MySQL over cleartext HTTP, driven by a Selenium-controlled browser, for mmt-security rules (issue #90, CIC-IDS2017 Thursday web attacks)
- **Requested:** 2026-12-03: issue #90 web attacks (brute force, XSS, SQLi) for rules 285-288 → attack-brute.pcap, attack-brute-slow.pcap, attack-xss.pcap, attack-sqli.pcap, benign.pcap

### Exchange

30 of 204 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 37254 → 80 [SYN]
  p0->>p1: [7] 8.194 s TCP 54558 → 80 [SYN]
  p0->>p1: [10] 8.198 s HTTP GET /setup.php HTTP/1.1
  p0->>p1: [12] 8.199 s TCP 54574 → 80 [SYN]
  p1-->>p0: [15] 8.201 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [17] 8.214 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p0->>p1: [18] 8.214 s TCP 54584 → 80 [SYN]
  p1-->>p0: [21] 8.214 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [22] 8.214 s TCP 54598 → 80 [SYN]
  p0->>p1: [25] 8.215 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p0->>p1: [27] 8.215 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [29] 8.215 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [31] 8.215 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [33] 8.215 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [35] 8.217 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [36] 8.217 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [38] 8.217 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [39] 8.236 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [40] 8.236 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [43] 8.306 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [44] 8.319 s HTTP HTTP/1.1 302 Found
  p0->>p1: [45] 8.323 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [46] 8.324 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [48] 11.309 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [49] 11.312 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [50] 11.318 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [51] 11.318 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [52] 11.319 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [53] 11.319 s TCP HTTP/1.1 200 OK
  p1-->>p0: [55] 11.319 s HTTP HTTP/1.1 200 OK  (PNG)
  Note over p0,p1: 174 more frame(s) not drawn, 87 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34", "36"]
  y-axis "frames"
  bar [6, 0, 0, 0, 41, 41, 11, 20, 16, 0, 6, 3, 9, 18, 6, 12, 9, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 110
  "TCP" : 94
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:204 bytes:147027
  ip                                     frames:204 bytes:147027
    tcp                                  frames:204 bytes:147027
      http                               frames:110 bytes:133487
        data-text-lines                  frames:40 bytes:80202
        media                            frames:3 bytes:3345
        png                              frames:4 bytes:9523
          tcp.segments                   frames:1 bytes:2200
        urlencoded-form                  frames:8 bytes:6454
        image-jfif                       frames:1 bytes:3895
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                75 108 kB        129 38 kB         204 147 kB        0.000000000        36.6511
```

Packets (first 40 of 204) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 37254 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809204009 TSecr=0 WS=128
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 74 80 → 37254 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125540648 TSecr=2809204009 WS=128
    3   0.000034   172.22.0.2 → 172.22.0.1   TCP 66 37254 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809204009 TSecr=4125540648
    4   0.000050   172.22.0.2 → 172.22.0.1   TCP 66 37254 → 80 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809204009 TSecr=4125540648
    5   0.000162   172.22.0.1 → 172.22.0.2   TCP 66 80 → 37254 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=4125540648 TSecr=2809204009
    6   0.000186   172.22.0.2 → 172.22.0.1   TCP 66 37254 → 80 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=2809204009 TSecr=4125540648
    7   8.194063   172.22.0.2 → 172.22.0.1   TCP 74 54558 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809212203 TSecr=0 WS=128
    8   8.194085   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54558 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125548842 TSecr=2809212203 WS=128
    9   8.194104   172.22.0.2 → 172.22.0.1   TCP 66 54558 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809212203 TSecr=4125548842
   10   8.197555   172.22.0.2 → 172.22.0.1   HTTP 504 GET /setup.php HTTP/1.1 
   11   8.197598   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54558 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4125548846 TSecr=2809212206
   12   8.198904   172.22.0.2 → 172.22.0.1   TCP 74 54574 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809212208 TSecr=0 WS=128
   13   8.198923   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54574 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125548847 TSecr=2809212208 WS=128
   14   8.198940   172.22.0.2 → 172.22.0.1   TCP 66 54574 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809212208 TSecr=4125548847
   15   8.201198   172.22.0.1 → 172.22.0.2   HTTP 2211 HTTP/1.1 200 OK  (text/html)
   16   8.201225   172.22.0.2 → 172.22.0.1   TCP 66 54558 → 80 [ACK] Seq=439 Ack=2146 Win=68480 Len=0 TSval=2809212210 TSecr=4125548849
   17   8.213800   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   18   8.214184   172.22.0.2 → 172.22.0.1   TCP 74 54584 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809212223 TSecr=0 WS=128
   19   8.214198   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54584 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125548862 TSecr=2809212223 WS=128
   20   8.214211   172.22.0.2 → 172.22.0.1   TCP 66 54584 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809212223 TSecr=4125548862
   21   8.214223   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   22   8.214364   172.22.0.2 → 172.22.0.1   TCP 74 54598 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2809212223 TSecr=0 WS=128
   23   8.214371   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54598 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4125548862 TSecr=2809212223 WS=128
   24   8.214378   172.22.0.2 → 172.22.0.1   TCP 66 54598 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2809212223 TSecr=4125548862
   25   8.214522   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   26   8.214532   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54574 [ACK] Seq=1 Ack=371 Win=64896 Len=0 TSval=4125548862 TSecr=2809212223
   27   8.214984   172.22.0.2 → 172.22.0.1   HTTP 508 GET /dvwa/images/logo.png HTTP/1.1 
   28   8.214998   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54584 [ACK] Seq=1 Ack=443 Win=64768 Len=0 TSval=4125548863 TSecr=2809212224
   29   8.215057   172.22.0.2 → 172.22.0.1   HTTP 511 GET /dvwa/images/spanner.png HTTP/1.1 
   30   8.215065   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54598 [ACK] Seq=1 Ack=446 Win=64768 Len=0 TSval=4125548863 TSecr=2809212224
   31   8.215113   172.22.0.1 → 172.22.0.2   HTTP 882 HTTP/1.1 200 OK  (application/javascript)
   32   8.215137   172.22.0.2 → 172.22.0.1   TCP 66 54574 → 80 [ACK] Seq=371 Ack=817 Win=63488 Len=0 TSval=2809212224 TSecr=4125548863
   33   8.215253   172.22.0.1 → 172.22.0.2   HTTP 5397 HTTP/1.1 200 OK  (PNG)
   34   8.215271   172.22.0.2 → 172.22.0.1   TCP 66 54584 → 80 [ACK] Seq=443 Ack=5332 Win=74752 Len=0 TSval=2809212224 TSecr=4125548863
   35   8.216593   172.22.0.2 → 172.22.0.1   HTTP 447 GET /dvwa/js/add_event_listeners.js HTTP/1.1 
   36   8.216781   172.22.0.1 → 172.22.0.2   HTTP 815 HTTP/1.1 200 OK  (PNG)
   37   8.216828   172.22.0.2 → 172.22.0.1   TCP 66 54598 → 80 [ACK] Seq=446 Ack=750 Win=63616 Len=0 TSval=2809212226 TSecr=4125548865
   38   8.216828   172.22.0.1 → 172.22.0.2   HTTP 691 HTTP/1.1 200 OK  (application/javascript)
   39   8.235927   172.22.0.2 → 172.22.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   40   8.236131   172.22.0.1 → 172.22.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
… 164 more
```

</details>

## Mechanism: DVWA web attacks through a Selenium-driven browser (password guessing, XSS, SQL injection)

**Who is who:** the attacker is the `generator` service, a headless Chromium driven by Selenium; the victim is the `victim` service, the real DVWA (Apache, PHP, MariaDB in one container). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: GET /setup.php, POST create_db (reset)
  A->>V: POST /login.php admin/password, POST /security.php low
  loop each guess or payload
    A->>V: form submit (GET ?username=..&password=.. / ?id=.. / ?name=.., or POST guestbook)
    V-->>A: 200 page (failure message, query rows or the reflected text)
  end
```

The browser fills and submits DVWA's own forms, so every request carries real browser headers, cookies (PHPSESSID, security=low) and the form's encoding (spaces as +, quotes as %27, < as %3C). Password guessing repeats the login form with a new password each time; DVWA at security low has no lockout and no delay, and answers each wrong guess with "Username and/or password incorrect." (brute page) or a redirect to the login page with "Login failed" (login.php). XSS puts HTML or script in a parameter that DVWA writes back into the page unescaped (reflected: name; stored: the guestbook; DOM: default). SQL injection puts SQL syntax in the id parameter that DVWA pastes into its query.

What a detector keys on: for guessing, many different password values from one client to one server in a short time (a person retries two or three times); for XSS and SQLi, markup or SQL grammar in a parameter value, after URL decoding.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server (DVWA)
  C->>V: POST /login.php (typo), then the right password
  C->>V: browse instructions, about, brute (1 wrong, 1 right)
  C->>V: sqli id=1..3, sqli_blind id=1, xss_r names (O'Neil & Sons), guestbook messages
```

A normal DVWA user with ordinary values; rules 285-287 stay silent.

### References

- [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — guessing passwords for one account
- [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — SQL injection against a web application
- [T1059.007 Command and Scripting Interpreter: JavaScript](https://attack.mitre.org/techniques/T1059/007/) — script run in the victim's browser by XSS
- [CAPEC-49 Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html), [CAPEC-112 Brute Force](https://capec.mitre.org/data/definitions/112.html)
- [CAPEC-63 Cross-Site Scripting](https://capec.mitre.org/data/definitions/63.html), [CAPEC-591 Reflected XSS](https://capec.mitre.org/data/definitions/591.html), [CAPEC-592 Stored XSS](https://capec.mitre.org/data/definitions/592.html)
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html)
- [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) (links not checked)
- [DVWA source](https://github.com/digininja/DVWA) — vulnerabilities/brute, xss_r, xss_s, xss_d, sqli, sqli_blind (security low)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=\"", "max": 2, "claim": "one wrong and one right password on the brute-force page"},
  {"filter": "http.request.method == \"POST\" && http.request.uri contains \"login.php\" && urlencoded-form.key == \"password\"", "min": 2, "max": 6, "claim": "a typo then the right password, plus the setup login (retried while the database starts)"},
  {"filter": "http.request.uri contains \"/vulnerabilities/sqli/?id=\"", "min": 3, "claim": "normal id lookups"},
  {"filter": "http.request.uri matches \"(?i)(%3C|<)(script|img|svg|iframe|body|a )\"", "max": 0, "claim": "no XSS markup"},
  {"filter": "http.request.uri matches \"(?i)union.select\"", "max": 0, "claim": "no SQL injection"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 204 frames (1..30000)
- PASS 'http' matches 110 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username="' matches 2 frame(s), expected 0..2 [claim: one wrong and one right password on the brute-force page]
- PASS 'http.request.method == "POST" && http.request.uri contains "login.php" && urlencoded-form.key == "password"' matches 3 frame(s), expected 2..6 [claim: a typo then the right password, plus the setup login (retried while the database starts)]
- PASS 'http.request.uri contains "/vulnerabilities/sqli/?id="' matches 3 frame(s), expected 3..∞ [claim: normal id lookups]
- PASS 'http.request.uri matches "(?i)(%3C|<)(script|img|svg|iframe|body|a )"' matches 0 frame(s), expected 0..0 [claim: no XSS markup]
- PASS 'http.request.uri matches "(?i)union.select"' matches 0 frame(s), expected 0..0 [claim: no SQL injection]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rate and window rules need real server timing and browser framing; the payload rules need the real DVWA forms' encodings
- **Server/client:** vulnerables/web-dvwa@sha256:dae203fe1164 (DVWA 1.10 on Apache 2.4/PHP/MariaDB); generator built from python:3.12-slim + Debian chromium + chromium-driver + selenium 4.27.1
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/selenium_dvwa.py benign` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-285-dvwa-web-attacks-generator:latest` | `sha256:91268cd2d8c3` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `558357540b845111…` | same |
| [`selenium_dvwa.py`](../selenium_dvwa.py) | `b600308432a32477…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `32b3714a1c5522eb…` | same |

Generator output (last 10 lines of [`benign.generator.log`](benign.generator.log)):

```text
sent /vulnerabilities/sqli/ 1
sent /vulnerabilities/sqli/ 2
sent /vulnerabilities/sqli/ 3
sent /vulnerabilities/sqli_blind/ 1
sent /vulnerabilities/xss_r/ Alice
sent /vulnerabilities/xss_r/ O'Neil & Sons
sent /vulnerabilities/xss_r/ Select Union Members
sent /vulnerabilities/xss_s/ Great site, thanks!
sent /vulnerabilities/xss_s/ Let's meet at 5 <3 - it's 1=1 fun
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`285.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
