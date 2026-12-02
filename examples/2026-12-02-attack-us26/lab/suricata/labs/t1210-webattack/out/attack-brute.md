# attack-brute.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:21:54Z; regenerate with: cyberlab doc <lab> attack-brute.pcap -->

25 GET /vulnerabilities/brute/?username=admin&password=<guess>; rule 1092032 (>=10 GET with password= in 60 s by_src) fires.

| | |
|---|---|
| Mission | Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `t1210-webattack` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:21:52Z |
| Frames | 250 (ether, pcap) |
| Duration | 4.831125 seconds (first packet 2026-12-02 20:21:42.350016 UTC) |
| Size | 31937 bytes |
| SHA-256 | `e3d7bc8f4b507cd9f0c82e4bfec940db01ec90d55454a72e2077a7352b31dc0b` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "150 frames" --> n1
  n1 -- "100 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `16:d2:2c:20:03:76` | `generator` (`python:3.12-slim`) | 150 | 100 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ee:e7:16:6a:72:69` | `victim` (`nginx:1.27-alpine`) | 100 | 150 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 250 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 46906 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password=…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 46914 → 80 [SYN]
  p0->>p1: [14] 0.201 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [16] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.402 s TCP 46922 → 80 [SYN]
  p0->>p1: [24] 0.402 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [26] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.603 s TCP 46926 → 80 [SYN]
  p0->>p1: [34] 0.603 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [36] 0.603 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.804 s TCP 46940 → 80 [SYN]
  p0->>p1: [44] 0.804 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [46] 0.804 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.005 s TCP 39558 → 80 [SYN]
  p0->>p1: [54] 1.005 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [56] 1.005 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.207 s TCP 39568 → 80 [SYN]
  p0->>p1: [64] 1.207 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [66] 1.207 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.409 s TCP 39574 → 80 [SYN]
  p0->>p1: [74] 1.409 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [76] 1.410 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 1.611 s TCP 39586 → 80 [SYN]
  p0->>p1: [84] 1.611 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [86] 1.611 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 1.812 s TCP 39598 → 80 [SYN]
  p0->>p1: [94] 1.812 s HTTP GET /vulnerabilities/brute/?username=admin#amp;password…
  p1-->>p0: [96] 1.812 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 220 more frame(s) not drawn, 175 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10]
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
eth                                      frames:250 bytes:27913
  ip                                     frames:250 bytes:27913
    tcp                                  frames:250 bytes:27913
      http                               frames:50 bytes:14313
        data                             frames:25 bytes:5750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               100 10 kB         150 17 kB         250 27 kB         0.000000000         4.8311
```

Packets (first 40 of 250) (`tshark -n -r attack-brute.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 46906 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759947748 TSecr=0 WS=128
    2   0.000011   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46906 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076284387 TSecr=2759947748 WS=128
    3   0.000023   172.22.0.2 → 172.22.0.1   TCP 66 46906 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759947748 TSecr=4076284387
    4   0.000055   172.22.0.2 → 172.22.0.1   HTTP 342 GET /vulnerabilities/brute/?username=admin&password=123456&Login=Login HTTP/1.1 
    5   0.000058   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46906 [ACK] Seq=1 Ack=277 Win=64896 Len=0 TSval=4076284387 TSecr=2759947748
    6   0.000181   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000195   172.22.0.2 → 172.22.0.1   TCP 66 46906 → 80 [ACK] Seq=277 Ack=165 Win=64128 Len=0 TSval=2759947748 TSecr=4076284387
    8   0.000356   172.22.0.2 → 172.22.0.1   TCP 66 46906 → 80 [FIN, ACK] Seq=277 Ack=165 Win=64128 Len=0 TSval=2759947748 TSecr=4076284387
    9   0.000367   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46906 [FIN, ACK] Seq=165 Ack=278 Win=64896 Len=0 TSval=4076284387 TSecr=2759947748
   10   0.000375   172.22.0.2 → 172.22.0.1   TCP 66 46906 → 80 [ACK] Seq=278 Ack=166 Win=64128 Len=0 TSval=2759947748 TSecr=4076284387
   11   0.200930   172.22.0.2 → 172.22.0.1   TCP 74 46914 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759947949 TSecr=0 WS=128
   12   0.200943   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46914 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076284588 TSecr=2759947949 WS=128
   13   0.200953   172.22.0.2 → 172.22.0.1   TCP 66 46914 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759947949 TSecr=4076284588
   14   0.200977   172.22.0.2 → 172.22.0.1   HTTP 345 GET /vulnerabilities/brute/?username=admin&password=password1&Login=Login HTTP/1.1 
   15   0.200979   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46914 [ACK] Seq=1 Ack=280 Win=64896 Len=0 TSval=4076284588 TSecr=2759947949
   16   0.201086   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   17   0.201100   172.22.0.2 → 172.22.0.1   TCP 66 46914 → 80 [ACK] Seq=280 Ack=165 Win=64128 Len=0 TSval=2759947949 TSecr=4076284588
   18   0.201219   172.22.0.2 → 172.22.0.1   TCP 66 46914 → 80 [FIN, ACK] Seq=280 Ack=165 Win=64128 Len=0 TSval=2759947949 TSecr=4076284588
   19   0.201231   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46914 [FIN, ACK] Seq=165 Ack=281 Win=64896 Len=0 TSval=4076284588 TSecr=2759947949
   20   0.201238   172.22.0.2 → 172.22.0.1   TCP 66 46914 → 80 [ACK] Seq=281 Ack=166 Win=64128 Len=0 TSval=2759947949 TSecr=4076284588
   21   0.401780   172.22.0.2 → 172.22.0.1   TCP 74 46922 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759948150 TSecr=0 WS=128
   22   0.401797   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46922 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076284789 TSecr=2759948150 WS=128
   23   0.401812   172.22.0.2 → 172.22.0.1   TCP 66 46922 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759948150 TSecr=4076284789
   24   0.401850   172.22.0.2 → 172.22.0.1   HTTP 342 GET /vulnerabilities/brute/?username=admin&password=qwerty&Login=Login HTTP/1.1 
   25   0.401854   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46922 [ACK] Seq=1 Ack=277 Win=64896 Len=0 TSval=4076284789 TSecr=2759948150
   26   0.401927   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   27   0.401938   172.22.0.2 → 172.22.0.1   TCP 66 46922 → 80 [ACK] Seq=277 Ack=165 Win=64128 Len=0 TSval=2759948150 TSecr=4076284789
   28   0.402045   172.22.0.2 → 172.22.0.1   TCP 66 46922 → 80 [FIN, ACK] Seq=277 Ack=165 Win=64128 Len=0 TSval=2759948150 TSecr=4076284789
   29   0.402067   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46922 [FIN, ACK] Seq=165 Ack=278 Win=64896 Len=0 TSval=4076284789 TSecr=2759948150
   30   0.402080   172.22.0.2 → 172.22.0.1   TCP 66 46922 → 80 [ACK] Seq=278 Ack=166 Win=64128 Len=0 TSval=2759948150 TSecr=4076284789
   31   0.602658   172.22.0.2 → 172.22.0.1   TCP 74 46926 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759948351 TSecr=0 WS=128
   32   0.602672   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46926 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076284990 TSecr=2759948351 WS=128
   33   0.602685   172.22.0.2 → 172.22.0.1   TCP 66 46926 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759948351 TSecr=4076284990
   34   0.602714   172.22.0.2 → 172.22.0.1   HTTP 343 GET /vulnerabilities/brute/?username=admin&password=letmein&Login=Login HTTP/1.1 
   35   0.602718   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46926 [ACK] Seq=1 Ack=278 Win=64896 Len=0 TSval=4076284990 TSecr=2759948351
   36   0.603178   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   37   0.603215   172.22.0.2 → 172.22.0.1   TCP 66 46926 → 80 [ACK] Seq=278 Ack=165 Win=64128 Len=0 TSval=2759948351 TSecr=4076284990
   38   0.603499   172.22.0.2 → 172.22.0.1   TCP 66 46926 → 80 [FIN, ACK] Seq=278 Ack=165 Win=64128 Len=0 TSval=2759948352 TSecr=4076284990
   39   0.603543   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46926 [FIN, ACK] Seq=165 Ack=279 Win=64896 Len=0 TSval=4076284991 TSecr=2759948352
   40   0.603573   172.22.0.2 → 172.22.0.1   TCP 66 46926 → 80 [ACK] Seq=279 Ack=166 Win=64128 Len=0 TSval=2759948352 TSecr=4076284991
… 210 more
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

25 password guesses through the brute module (GET).

```mermaid
flowchart LR
  A[attacker] -->|GET password=guess x25| V[victim]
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
  {"filter": "http.request.uri contains \"/vulnerabilities/brute/?username=admin&password=\"", "min": 25, "claim": "25 password guesses, GET"},
  {"filter": "http.request", "min": 25},
  {"filter": "http.response.code == 200", "min": 25}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 250 frames (1..10000)
- PASS 'http.request.uri contains "/vulnerabilities/brute/?username=admin&password="' matches 25 frame(s), expected 25..∞ [claim: 25 password guesses, GET]
- PASS 'http.request' matches 25 frame(s), expected 25..∞
- PASS 'http.response.code == 200' matches 25 frame(s), expected 25..∞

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

- **Generator:** lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- **Command:** `cyberlab run <lab> attack-brute`
- **Environment:** `MODE=attack-brute`, `PCAP=attack-brute`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-brute.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack-brute.jsonl` |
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

Generator output (last 15 lines of [`attack-brute.generator.log`](attack-brute.generator.log)):

```text
brute-get-11: 200
brute-get-12: 200
brute-get-13: 200
brute-get-14: 200
brute-get-15: 200
brute-get-16: 200
brute-get-17: 200
brute-get-18: 200
brute-get-19: 200
brute-get-20: 200
brute-get-21: 200
brute-get-22: 200
brute-get-23: 200
brute-get-24: 200
brute-get-25: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-webattack`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-brute` with the copy as `<lab-dir>`. It regenerates `out/attack-brute.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
