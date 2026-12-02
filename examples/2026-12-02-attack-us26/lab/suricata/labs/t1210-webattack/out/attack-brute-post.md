# attack-brute-post.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:22:11Z; regenerate with: cyberlab doc <lab> attack-brute-post.pcap -->

25 POST /login.php username=admin&password=<guess>; rule 1092033 (>=10 POST bodies with password= in 60 s by_src) fires.

| | |
|---|---|
| Mission | Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `t1210-webattack` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:22:10Z |
| Frames | 300 (ether, pcap) |
| Duration | 4.833790 seconds (first packet 2026-12-02 20:22:00.404443 UTC) |
| Size | 38537 bytes |
| SHA-256 | `b418b99986a64ce01ae144630fda935cc7cee7abccd802deff5ecd19bd88f7f4` |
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
  n0 -- "175 frames" --> n1
  n1 -- "125 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `9a:41:bc:95:e7:e3` | `generator` (`python:3.12-slim`) | 175 | 125 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `1a:c1:23:b1:3a:d8` | `victim` (`nginx:1.27-alpine`) | 125 | 175 | Docker, while the lab ran |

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

30 of 300 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 45608 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /login.php HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-ur…
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.201 s TCP 45624 → 80 [SYN]
  p0->>p1: [16] 0.201 s TCP POST /login.php HTTP/1.1
  p0->>p1: [18] 0.201 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [20] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 0.402 s TCP 45630 → 80 [SYN]
  p0->>p1: [28] 0.402 s TCP POST /login.php HTTP/1.1
  p0->>p1: [30] 0.402 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [32] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [37] 0.603 s TCP 45646 → 80 [SYN]
  p0->>p1: [40] 0.603 s TCP POST /login.php HTTP/1.1
  p0->>p1: [42] 0.603 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [44] 0.603 s HTTP HTTP/1.1 200 OK
  p0->>p1: [49] 0.804 s TCP 45662 → 80 [SYN]
  p0->>p1: [52] 0.805 s TCP POST /login.php HTTP/1.1
  p0->>p1: [54] 0.805 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [56] 0.805 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.006 s TCP 45676 → 80 [SYN]
  p0->>p1: [64] 1.006 s TCP POST /login.php HTTP/1.1
  p0->>p1: [66] 1.006 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [68] 1.006 s HTTP HTTP/1.1 200 OK
  p0->>p1: [73] 1.207 s TCP 45688 → 80 [SYN]
  p0->>p1: [76] 1.207 s TCP POST /login.php HTTP/1.1
  p0->>p1: [78] 1.207 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [80] 1.207 s HTTP HTTP/1.1 200 OK
  p0->>p1: [85] 1.409 s TCP 45696 → 80 [SYN]
  p0->>p1: [88] 1.409 s TCP POST /login.php HTTP/1.1
  Note over p0,p1: 270 more frame(s) not drawn, 200 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 250
  "HTTP" : 50
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:300 bytes:33713
  ip                                     frames:300 bytes:33713
    tcp                                  frames:300 bytes:33713
      http                               frames:50 bytes:9563
        urlencoded-form                  frames:25 bytes:3813
          tcp.segments                   frames:25 bytes:3813
        data                             frames:25 bytes:5750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               125 12 kB         175 21 kB         300 33 kB         0.000000000         4.8338
```

Packets (first 40 of 300) (`tshark -n -r attack-brute-post.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 45608 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759965802 TSecr=0 WS=128
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45608 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076302442 TSecr=2759965802 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 45608 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759965803 TSecr=4076302442
    4   0.000085   172.22.0.2 → 172.22.0.1   TCP 356 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000091   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45608 [ACK] Seq=1 Ack=291 Win=64896 Len=0 TSval=4076302442 TSecr=2759965803
    6   0.000113   172.22.0.2 → 172.22.0.1   HTTP 152 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
    7   0.000125   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45608 [ACK] Seq=1 Ack=377 Win=64896 Len=0 TSval=4076302442 TSecr=2759965803
    8   0.000203   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    9   0.000213   172.22.0.2 → 172.22.0.1   TCP 66 45608 → 80 [ACK] Seq=377 Ack=165 Win=64128 Len=0 TSval=2759965803 TSecr=4076302442
   10   0.000385   172.22.0.2 → 172.22.0.1   TCP 66 45608 → 80 [FIN, ACK] Seq=377 Ack=165 Win=64128 Len=0 TSval=2759965803 TSecr=4076302442
   11   0.000409   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45608 [FIN, ACK] Seq=165 Ack=378 Win=64896 Len=0 TSval=4076302442 TSecr=2759965803
   12   0.000424   172.22.0.2 → 172.22.0.1   TCP 66 45608 → 80 [ACK] Seq=378 Ack=166 Win=64128 Len=0 TSval=2759965803 TSecr=4076302442
   13   0.200868   172.22.0.2 → 172.22.0.1   TCP 74 45624 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759966003 TSecr=0 WS=128
   14   0.200881   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45624 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076302642 TSecr=2759966003 WS=128
   15   0.200891   172.22.0.2 → 172.22.0.1   TCP 66 45624 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759966003 TSecr=4076302642
   16   0.200914   172.22.0.2 → 172.22.0.1   TCP 356 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   17   0.200916   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45624 [ACK] Seq=1 Ack=291 Win=64896 Len=0 TSval=4076302642 TSecr=2759966003
   18   0.200924   172.22.0.2 → 172.22.0.1   HTTP 155 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   19   0.200926   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45624 [ACK] Seq=1 Ack=380 Win=64896 Len=0 TSval=4076302642 TSecr=2759966003
   20   0.201016   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   21   0.201028   172.22.0.2 → 172.22.0.1   TCP 66 45624 → 80 [ACK] Seq=380 Ack=165 Win=64128 Len=0 TSval=2759966004 TSecr=4076302643
   22   0.201145   172.22.0.2 → 172.22.0.1   TCP 66 45624 → 80 [FIN, ACK] Seq=380 Ack=165 Win=64128 Len=0 TSval=2759966004 TSecr=4076302643
   23   0.201158   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45624 [FIN, ACK] Seq=165 Ack=381 Win=64896 Len=0 TSval=4076302643 TSecr=2759966004
   24   0.201167   172.22.0.2 → 172.22.0.1   TCP 66 45624 → 80 [ACK] Seq=381 Ack=166 Win=64128 Len=0 TSval=2759966004 TSecr=4076302643
   25   0.401978   172.22.0.2 → 172.22.0.1   TCP 74 45630 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759966204 TSecr=0 WS=128
   26   0.402000   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45630 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076302844 TSecr=2759966204 WS=128
   27   0.402018   172.22.0.2 → 172.22.0.1   TCP 66 45630 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759966205 TSecr=4076302844
   28   0.402076   172.22.0.2 → 172.22.0.1   TCP 356 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   29   0.402083   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45630 [ACK] Seq=1 Ack=291 Win=64896 Len=0 TSval=4076302844 TSecr=2759966205
   30   0.402097   172.22.0.2 → 172.22.0.1   HTTP 152 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   31   0.402099   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45630 [ACK] Seq=1 Ack=377 Win=64896 Len=0 TSval=4076302844 TSecr=2759966205
   32   0.402173   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   33   0.402194   172.22.0.2 → 172.22.0.1   TCP 66 45630 → 80 [ACK] Seq=377 Ack=165 Win=64128 Len=0 TSval=2759966205 TSecr=4076302844
   34   0.402410   172.22.0.2 → 172.22.0.1   TCP 66 45630 → 80 [FIN, ACK] Seq=377 Ack=165 Win=64128 Len=0 TSval=2759966205 TSecr=4076302844
   35   0.402431   172.22.0.1 → 172.22.0.2   TCP 66 80 → 45630 [FIN, ACK] Seq=165 Ack=378 Win=64896 Len=0 TSval=4076302844 TSecr=2759966205
   36   0.402447   172.22.0.2 → 172.22.0.1   TCP 66 45630 → 80 [ACK] Seq=378 Ack=166 Win=64128 Len=0 TSval=2759966205 TSecr=4076302844
   37   0.603259   172.22.0.2 → 172.22.0.1   TCP 74 45646 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759966406 TSecr=0 WS=128
   38   0.603279   172.22.0.1 → 172.22.0.2   TCP 74 80 → 45646 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076303045 TSecr=2759966406 WS=128
   39   0.603297   172.22.0.2 → 172.22.0.1   TCP 66 45646 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759966406 TSecr=4076303045
   40   0.603338   172.22.0.2 → 172.22.0.1   TCP 356 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
… 260 more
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

25 password guesses through login.php (POST).

```mermaid
flowchart LR
  A[attacker] -->|POST password=guess x25| V[victim]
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
  {"filter": "http.request.method == \"POST\" && urlencoded-form.key == \"password\"", "min": 25, "claim": "25 password guesses, POST login.php"},
  {"filter": "http.response.code == 200", "min": 25}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 300 frames (1..10000)
- PASS 'http.request.method == "POST" && urlencoded-form.key == "password"' matches 25 frame(s), expected 25..∞ [claim: 25 password guesses, POST login.php]
- PASS 'http.response.code == 200' matches 25 frame(s), expected 25..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-brute-post"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-brute-post.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-brute-post.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- **Command:** `cyberlab run <lab> attack-brute-post`
- **Environment:** `MODE=attack-brute-post`, `PCAP=attack-brute-post`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-brute-post.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack-brute-post.jsonl` |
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

Generator output (last 15 lines of [`attack-brute-post.generator.log`](attack-brute-post.generator.log)):

```text
brute-post-11: 200
brute-post-12: 200
brute-post-13: 200
brute-post-14: 200
brute-post-15: 200
brute-post-16: 200
brute-post-17: 200
brute-post-18: 200
brute-post-19: 200
brute-post-20: 200
brute-post-21: 200
brute-post-22: 200
brute-post-23: 200
brute-post-24: 200
brute-post-25: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-webattack`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-brute-post` with the copy as `<lab-dir>`. It regenerates `out/attack-brute-post.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
