# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:22:41Z; regenerate with: cyberlab doc <lab> benign.pcap -->

One login per form, page browsing, harmless guestbook text, pings of an address and a host name; rules 1092030-1092034 stay silent.

| | |
|---|---|
| Mission | Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `t1210-webattack` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:22:40Z |
| Frames | 170 (ether, pcap) |
| Duration | 3.020599 seconds (first packet 2026-12-02 20:22:32.274747 UTC) |
| Size | 21309 bytes |
| SHA-256 | `bd7c5cb1be562d7788611d0c349b3d2c40c2bf999e15b908a6d067e50b6a7e0a` |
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
  n0 -- "101 frames" --> n1
  n1 -- "69 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `42:ec:5b:0e:bb:4d` | `generator` (`python:3.12-slim`) | 101 | 69 | Docker, while the lab ran |
| Server | `172.22.0.1` | `da:48:f8:9b:8c:18` | `victim` (`nginx:1.27-alpine`) | 69 | 101 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (https://attack.mitre.org/techniques/T1210/, fetched 2026-12-02) |
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing (https://attack.mitre.org/techniques/T1110/001/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting |
| Attack pattern (CAPEC) | [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) | OS Command Injection |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (fetched 2026-12-02, chosen by description) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA modules xss_r (GET name), xss_s (POST mtxMessage), brute (GET username/password/Login), login.php (POST), exec (POST ip) → the lab sends the requests a selenium- or script-driven attack would send to each module

## What it contains

- **Protocol:** HTTP over TCP 80 (cleartext)
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** DVWA web application attacks in HTTP requests (XSS, password guessing, OS command injection) against a web server, for Suricata rules
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack-xss.pcap, attack-brute.pcap, attack-brute-post.pcap, attack-cmdi.pcap, benign.pcap

### Exchange

30 of 170 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 55976 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /login.php HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-ur…
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.202 s TCP 55978 → 80 [SYN]
  p0->>p1: [16] 0.203 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [18] 0.203 s HTTP HTTP/1.1 200 OK
  p0->>p1: [23] 0.404 s TCP 55992 → 80 [SYN]
  p0->>p1: [26] 0.405 s HTTP GET /vulnerabilities/xss_r/?name=Jean-Luc+O#37;27Neil …
  p1-->>p0: [28] 0.405 s HTTP HTTP/1.1 200 OK
  p0->>p1: [33] 0.606 s TCP 56006 → 80 [SYN]
  p0->>p1: [36] 0.607 s HTTP GET /vulnerabilities/xss_r/?name=a+#37;3C+b+and+c+#37;3E+…
  p1-->>p0: [38] 0.607 s HTTP HTTP/1.1 200 OK
  p0->>p1: [43] 0.808 s TCP 56016 → 80 [SYN]
  p0->>p1: [46] 0.808 s TCP POST /vulnerabilities/xss_s/ HTTP/1.1
  p0->>p1: [48] 0.808 s HTTP POST /vulnerabilities/xss_s/ HTTP/1.1  (application…
  p1-->>p0: [50] 0.808 s HTTP HTTP/1.1 200 OK
  p0->>p1: [55] 1.009 s TCP 44636 → 80 [SYN]
  p0->>p1: [58] 1.010 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [60] 1.010 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [62] 1.010 s HTTP HTTP/1.1 200 OK
  p0->>p1: [67] 1.210 s TCP 44646 → 80 [SYN]
  p0->>p1: [70] 1.211 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [72] 1.211 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [74] 1.211 s HTTP HTTP/1.1 200 OK
  p0->>p1: [79] 1.411 s TCP 44648 → 80 [SYN]
  p0->>p1: [82] 1.412 s HTTP GET /index.php HTTP/1.1
  p1-->>p0: [84] 1.412 s HTTP HTTP/1.1 200 OK
  p0->>p1: [89] 1.613 s TCP 44656 → 80 [SYN]
  p0->>p1: [92] 1.613 s HTTP GET /instructions.php HTTP/1.1
  Note over p0,p1: 140 more frame(s) not drawn, 117 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [12, 10, 10, 10, 12, 12, 12, 10, 10, 10, 10, 10, 10, 10, 10, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 138
  "HTTP" : 32
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:170 bytes:18565
  ip                                     frames:170 bytes:18565
    tcp                                  frames:170 bytes:18565
      http                               frames:32 bytes:7701
        urlencoded-form                  frames:5 bytes:669
          tcp.segments                   frames:5 bytes:669
        data                             frames:16 bytes:3680
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                69 7306 bytes     101 11 kB         170 18 kB         0.000000000         3.0206
```

Packets (first 40 of 170) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 55976 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759997673 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 74 80 → 55976 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076334312 TSecr=2759997673 WS=128
    3   0.000030   172.22.0.2 → 172.22.0.1   TCP 66 55976 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759997673 TSecr=4076334312
    4   0.000076   172.22.0.2 → 172.22.0.1   TCP 356 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000085   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55976 [ACK] Seq=1 Ack=291 Win=64896 Len=0 TSval=4076334312 TSecr=2759997673
    6   0.000096   172.22.0.2 → 172.22.0.1   HTTP 154 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
    7   0.000101   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55976 [ACK] Seq=1 Ack=379 Win=64896 Len=0 TSval=4076334312 TSecr=2759997673
    8   0.000189   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    9   0.000203   172.22.0.2 → 172.22.0.1   TCP 66 55976 → 80 [ACK] Seq=379 Ack=165 Win=64128 Len=0 TSval=2759997673 TSecr=4076334312
   10   0.000493   172.22.0.2 → 172.22.0.1   TCP 66 55976 → 80 [FIN, ACK] Seq=379 Ack=165 Win=64128 Len=0 TSval=2759997673 TSecr=4076334312
   11   0.000518   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55976 [FIN, ACK] Seq=165 Ack=380 Win=64896 Len=0 TSval=4076334312 TSecr=2759997673
   12   0.000537   172.22.0.2 → 172.22.0.1   TCP 66 55976 → 80 [ACK] Seq=380 Ack=166 Win=64128 Len=0 TSval=2759997673 TSecr=4076334312
   13   0.202466   172.22.0.2 → 172.22.0.1   TCP 74 55978 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759997875 TSecr=0 WS=128
   14   0.202520   172.22.0.1 → 172.22.0.2   TCP 74 80 → 55978 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076334514 TSecr=2759997875 WS=128
   15   0.202564   172.22.0.2 → 172.22.0.1   TCP 66 55978 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759997875 TSecr=4076334514
   16   0.202707   172.22.0.2 → 172.22.0.1   HTTP 344 GET /vulnerabilities/brute/?username=admin&password=password&Login=Login HTTP/1.1 
   17   0.202723   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55978 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=4076334515 TSecr=2759997876
   18   0.202992   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   19   0.203034   172.22.0.2 → 172.22.0.1   TCP 66 55978 → 80 [ACK] Seq=279 Ack=165 Win=64128 Len=0 TSval=2759997876 TSecr=4076334515
   20   0.203584   172.22.0.2 → 172.22.0.1   TCP 66 55978 → 80 [FIN, ACK] Seq=279 Ack=165 Win=64128 Len=0 TSval=2759997876 TSecr=4076334515
   21   0.203653   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55978 [FIN, ACK] Seq=165 Ack=280 Win=64896 Len=0 TSval=4076334515 TSecr=2759997876
   22   0.203715   172.22.0.2 → 172.22.0.1   TCP 66 55978 → 80 [ACK] Seq=280 Ack=166 Win=64128 Len=0 TSval=2759997877 TSecr=4076334515
   23   0.404414   172.22.0.2 → 172.22.0.1   TCP 74 55992 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759998077 TSecr=0 WS=128
   24   0.404444   172.22.0.1 → 172.22.0.2   TCP 74 80 → 55992 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076334716 TSecr=2759998077 WS=128
   25   0.404470   172.22.0.2 → 172.22.0.1   TCP 66 55992 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759998077 TSecr=4076334716
   26   0.404532   172.22.0.2 → 172.22.0.1   HTTP 322 GET /vulnerabilities/xss_r/?name=Jean-Luc+O%27Neil HTTP/1.1 
   27   0.404542   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55992 [ACK] Seq=1 Ack=257 Win=65024 Len=0 TSval=4076334716 TSecr=2759998077
   28   0.404705   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   29   0.404734   172.22.0.2 → 172.22.0.1   TCP 66 55992 → 80 [ACK] Seq=257 Ack=165 Win=64128 Len=0 TSval=2759998078 TSecr=4076334717
   30   0.405058   172.22.0.2 → 172.22.0.1   TCP 66 55992 → 80 [FIN, ACK] Seq=257 Ack=165 Win=64128 Len=0 TSval=2759998078 TSecr=4076334717
   31   0.405141   172.22.0.1 → 172.22.0.2   TCP 66 80 → 55992 [FIN, ACK] Seq=165 Ack=258 Win=65024 Len=0 TSval=4076334717 TSecr=2759998078
   32   0.405172   172.22.0.2 → 172.22.0.1   TCP 66 55992 → 80 [ACK] Seq=258 Ack=166 Win=64128 Len=0 TSval=2759998078 TSecr=4076334717
   33   0.606476   172.22.0.2 → 172.22.0.1   TCP 74 56006 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759998279 TSecr=0 WS=128
   34   0.606516   172.22.0.1 → 172.22.0.2   TCP 74 80 → 56006 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076334918 TSecr=2759998279 WS=128
   35   0.606544   172.22.0.2 → 172.22.0.1   TCP 66 56006 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759998279 TSecr=4076334918
   36   0.606609   172.22.0.2 → 172.22.0.1   HTTP 324 GET /vulnerabilities/xss_r/?name=a+%3C+b+and+c+%3E+d HTTP/1.1 
   37   0.606619   172.22.0.1 → 172.22.0.2   TCP 66 80 → 56006 [ACK] Seq=1 Ack=259 Win=65024 Len=0 TSval=4076334918 TSecr=2759998279
   38   0.606921   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   39   0.606987   172.22.0.2 → 172.22.0.1   TCP 66 56006 → 80 [ACK] Seq=259 Ack=165 Win=64128 Len=0 TSval=2759998280 TSecr=4076334919
   40   0.607293   172.22.0.2 → 172.22.0.1   TCP 66 56006 → 80 [FIN, ACK] Seq=259 Ack=165 Win=64128 Len=0 TSval=2759998280 TSecr=4076334919
… 130 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the attacker's browser automation (selenium in the original dataset, a stdlib client here)
- victim: web server (nginx standing in for DVWA)

DVWA exposes deliberately vulnerable modules. XSS: script markup in a parameter is echoed into the page. Brute force: the login form is submitted again and again with guessed passwords. Command injection: the ping form passes ip to a shell, so a separator (; | && backtick $()) appends a command.

```mermaid
sequenceDiagram
  participant G as generator (attacker)
  participant V as victim (web app)
  G->>V: GET /vulnerabilities/xss_r/?name=%3Cscript%3E...
  G->>V: GET /vulnerabilities/brute/?username=admin&password=guess (x25)
  G->>V: POST /vulnerabilities/exec/ ip=127.0.0.1;cat /etc/passwd
  V-->>G: 200 OK
```

### In this trace

A normal session.

```mermaid
flowchart LR
  U[user] -->|1 login, pages, guestbook, ping| V[victim]
```

### References

- T1210 Exploitation of Remote Services: https://attack.mitre.org/techniques/T1210/
- T1110.001 Password Guessing: https://attack.mitre.org/techniques/T1110/001/
- CAPEC-63: https://capec.mitre.org/data/definitions/63.html
- CAPEC-88: https://capec.mitre.org/data/definitions/88.html
- CAPEC-49: https://capec.mitre.org/data/definitions/49.html
- DVWA: https://github.com/digininja/DVWA

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 16},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "urlencoded-form.key == \"password\" || http.request.uri contains \"password=\"", "min": 2, "max": 3, "claim": "a few logins only, below the brute-force threshold"},
  {"filter": "lower(http.request.uri) contains \"%3cscript\" || lower(http.request.uri) contains \"onerror=\"", "max": 0, "claim": "no XSS markers"},
  {"filter": "http.response.code == 200", "min": 16}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 170 frames (1..10000)
- PASS 'http.request' matches 16 frame(s), expected 16..∞
- PASS 'http' matches 32 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'urlencoded-form.key == "password" || http.request.uri contains "password="' matches 2 frame(s), expected 2..3 [claim: a few logins only, below the brute-force threshold]
- PASS 'lower(http.request.uri) contains "%3cscript" || lower(http.request.uri) contains "onerror="' matches 0 frame(s), expected 0..0 [claim: no XSS markers]
- PASS 'http.response.code == 200' matches 16 frame(s), expected 16..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/benign.jsonl` |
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
| [`client.py`](../client.py) | `01c108a66aea7645…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `6d51eb38f4916b27…` | same |
| [`nginx.conf`](../nginx.conf) | `99e080523ec8d94a…` | same |
| [`payloads/attack-brute-post.jsonl`](../payloads/attack-brute-post.jsonl) | `06b37963c2a8e4b0…` | same |
| [`payloads/attack-brute.jsonl`](../payloads/attack-brute.jsonl) | `7204c1219a60e318…` | same |
| [`payloads/attack-cmdi.jsonl`](../payloads/attack-cmdi.jsonl) | `99c369b4bd41787f…` | same |
| [`payloads/attack-xss.jsonl`](../payloads/attack-xss.jsonl) | `ad4e44adc25b00ae…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `16538a494bf5cc9a…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
brute-ok: 200
xss-r-name: 200
xss-r-lt: 200
guestbook: 200
ping: 200
ping-host: 200
page-1: 200
page-2: 200
page-3: 200
page-4: 200
page-5: 200
page-6: 200
page-7: 200
search: 200
change-pw: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-webattack`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
