# attack-xss.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:21:36Z; regenerate with: cyberlab doc <lab> attack-xss.pcap -->

9 reflected XSS GETs and 5 stored XSS POSTs; rule 1092030 (XSS in URI) and rule 1092031 (XSS in body) fire.

| | |
|---|---|
| Mission | Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `t1210-webattack` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:21:35Z |
| Frames | 150 (ether, pcap) |
| Duration | 2.615907 seconds (first packet 2026-12-02 20:21:26.983204 UTC) |
| Size | 19451 bytes |
| SHA-256 | `a3816d4607d1f2fd1ae3314a8678e53dc001bf0fd8878b7f274c1f9b6acef2bf` |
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
  n0 -- "89 frames" --> n1
  n1 -- "61 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `9a:bc:00:bc:cd:3b` | `generator` (`python:3.12-slim`) | 89 | 61 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `62:2b:f6:47:bd:78` | `victim` (`nginx:1.27-alpine`) | 61 | 89 | Docker, while the lab ran |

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

30 of 150 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 40344 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Cscript#37;3Ealert#37;2…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 40354 → 80 [SYN]
  p0->>p1: [14] 0.201 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Cscript#37;3Ealert#37;…
  p1-->>p0: [16] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.402 s TCP 40362 → 80 [SYN]
  p0->>p1: [24] 0.402 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Cimg+src#37;3Dx+one…
  p1-->>p0: [26] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.603 s TCP 40376 → 80 [SYN]
  p0->>p1: [34] 0.603 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Csvg#37;2Fonload#37;3D…
  p1-->>p0: [36] 0.603 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.804 s TCP 40388 → 80 [SYN]
  p0->>p1: [44] 0.804 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Cbody+onload#37;3Da…
  p1-->>p0: [46] 0.805 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.006 s TCP 40396 → 80 [SYN]
  p0->>p1: [54] 1.006 s HTTP GET /vulnerabilities/xss_r/?name=#37;3CScRiPt#37;3Ealert#37;…
  p1-->>p0: [56] 1.006 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.207 s TCP 40412 → 80 [SYN]
  p0->>p1: [64] 1.207 s HTTP GET /vulnerabilities/xss_r/?name=#37;22#37;3E#37;3Cscript#37;3E…
  p1-->>p0: [66] 1.207 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.408 s TCP 40424 → 80 [SYN]
  p0->>p1: [74] 1.408 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Ca+href#37;3D#37;22jav…
  p1-->>p0: [76] 1.408 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 1.609 s TCP 40440 → 80 [SYN]
  p0->>p1: [84] 1.609 s HTTP GET /vulnerabilities/xss_r/?name=#37;3Ciframe+src#37;3Dja…
  p1-->>p0: [86] 1.609 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 1.810 s TCP 40442 → 80 [SYN]
  p0->>p1: [94] 1.811 s TCP POST /vulnerabilities/xss_s/ HTTP/1.1
  p0->>p1: [96] 1.811 s HTTP POST /vulnerabilities/xss_s/ HTTP/1.1  (application…
  Note over p0,p1: 120 more frame(s) not drawn, 103 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6"]
  y-axis "frames"
  bar [10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 12, 0, 12, 0, 12, 0, 12, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 122
  "HTTP" : 28
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:150 bytes:17027
  ip                                     frames:150 bytes:17027
    tcp                                  frames:150 bytes:17027
      http                               frames:28 bytes:7235
        data                             frames:14 bytes:3220
        urlencoded-form                  frames:5 bytes:780
          tcp.segments                   frames:5 bytes:780
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                61 6434 bytes      89 10 kB         150 17 kB         0.000000000         2.6159
```

Packets (first 40 of 150) (`tshark -n -r attack-xss.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 40344 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759932381 TSecr=0 WS=128
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40344 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076269020 TSecr=2759932381 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 40344 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759932381 TSecr=4076269020
    4   0.000088   172.22.0.2 → 172.22.0.1   HTTP 344 GET /vulnerabilities/xss_r/?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E HTTP/1.1 
    5   0.000095   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40344 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=4076269020 TSecr=2759932381
    6   0.000190   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000208   172.22.0.2 → 172.22.0.1   TCP 66 40344 → 80 [ACK] Seq=279 Ack=165 Win=64128 Len=0 TSval=2759932381 TSecr=4076269020
    8   0.000469   172.22.0.2 → 172.22.0.1   TCP 66 40344 → 80 [FIN, ACK] Seq=279 Ack=165 Win=64128 Len=0 TSval=2759932382 TSecr=4076269020
    9   0.000494   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40344 [FIN, ACK] Seq=165 Ack=280 Win=64896 Len=0 TSval=4076269021 TSecr=2759932382
   10   0.000514   172.22.0.2 → 172.22.0.1   TCP 66 40344 → 80 [ACK] Seq=280 Ack=166 Win=64128 Len=0 TSval=2759932382 TSecr=4076269021
   11   0.201027   172.22.0.2 → 172.22.0.1   TCP 74 40354 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759932582 TSecr=0 WS=128
   12   0.201041   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40354 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076269221 TSecr=2759932582 WS=128
   13   0.201051   172.22.0.2 → 172.22.0.1   TCP 66 40354 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759932582 TSecr=4076269221
   14   0.201076   172.22.0.2 → 172.22.0.1   HTTP 358 GET /vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28document.cookie%29%3C%2Fscript%3E HTTP/1.1 
   15   0.201079   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40354 [ACK] Seq=1 Ack=293 Win=64896 Len=0 TSval=4076269221 TSecr=2759932582
   16   0.201171   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   17   0.201184   172.22.0.2 → 172.22.0.1   TCP 66 40354 → 80 [ACK] Seq=293 Ack=165 Win=64128 Len=0 TSval=2759932582 TSecr=4076269221
   18   0.201335   172.22.0.2 → 172.22.0.1   TCP 66 40354 → 80 [FIN, ACK] Seq=293 Ack=165 Win=64128 Len=0 TSval=2759932583 TSecr=4076269221
   19   0.201390   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40354 [FIN, ACK] Seq=165 Ack=294 Win=64896 Len=0 TSval=4076269222 TSecr=2759932583
   20   0.201405   172.22.0.2 → 172.22.0.1   TCP 66 40354 → 80 [ACK] Seq=294 Ack=166 Win=64128 Len=0 TSval=2759932583 TSecr=4076269222
   21   0.402081   172.22.0.2 → 172.22.0.1   TCP 74 40362 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759932783 TSecr=0 WS=128
   22   0.402102   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40362 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076269422 TSecr=2759932783 WS=128
   23   0.402120   172.22.0.2 → 172.22.0.1   TCP 66 40362 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759932783 TSecr=4076269422
   24   0.402160   172.22.0.2 → 172.22.0.1   HTTP 345 GET /vulnerabilities/xss_r/?name=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E HTTP/1.1 
   25   0.402166   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40362 [ACK] Seq=1 Ack=280 Win=64896 Len=0 TSval=4076269422 TSecr=2759932783
   26   0.402288   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   27   0.402304   172.22.0.2 → 172.22.0.1   TCP 66 40362 → 80 [ACK] Seq=280 Ack=165 Win=64128 Len=0 TSval=2759932784 TSecr=4076269423
   28   0.402519   172.22.0.2 → 172.22.0.1   TCP 66 40362 → 80 [FIN, ACK] Seq=280 Ack=165 Win=64128 Len=0 TSval=2759932784 TSecr=4076269423
   29   0.402546   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40362 [FIN, ACK] Seq=165 Ack=281 Win=64896 Len=0 TSval=4076269423 TSecr=2759932784
   30   0.402566   172.22.0.2 → 172.22.0.1   TCP 66 40362 → 80 [ACK] Seq=281 Ack=166 Win=64128 Len=0 TSval=2759932784 TSecr=4076269423
   31   0.603193   172.22.0.2 → 172.22.0.1   TCP 74 40376 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759932984 TSecr=0 WS=128
   32   0.603223   172.22.0.1 → 172.22.0.2   TCP 74 80 → 40376 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076269624 TSecr=2759932984 WS=128
   33   0.603246   172.22.0.2 → 172.22.0.1   TCP 66 40376 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759932985 TSecr=4076269624
   34   0.603298   172.22.0.2 → 172.22.0.1   HTTP 346 GET /vulnerabilities/xss_r/?name=%3Csvg%2Fonload%3Dalert%28%27XSS%27%29%3E HTTP/1.1 
   35   0.603305   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40376 [ACK] Seq=1 Ack=281 Win=64896 Len=0 TSval=4076269624 TSecr=2759932985
   36   0.603428   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   37   0.603447   172.22.0.2 → 172.22.0.1   TCP 66 40376 → 80 [ACK] Seq=281 Ack=165 Win=64128 Len=0 TSval=2759932985 TSecr=4076269624
   38   0.603657   172.22.0.2 → 172.22.0.1   TCP 66 40376 → 80 [FIN, ACK] Seq=281 Ack=165 Win=64128 Len=0 TSval=2759932985 TSecr=4076269624
   39   0.603688   172.22.0.1 → 172.22.0.2   TCP 66 80 → 40376 [FIN, ACK] Seq=165 Ack=282 Win=64896 Len=0 TSval=4076269624 TSecr=2759932985
   40   0.603707   172.22.0.2 → 172.22.0.1   TCP 66 40376 → 80 [ACK] Seq=282 Ack=166 Win=64128 Len=0 TSval=2759932985 TSecr=4076269624
… 110 more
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

Reflected XSS in name (GET) and stored XSS in mtxMessage (POST).

```mermaid
flowchart LR
  A[attacker] -->|GET name=XSS x9, POST mtxMessage=XSS x5| V[victim]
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
  {"filter": "http.request", "min": 14},
  {"filter": "lower(http.request.uri) contains \"%3cscript\" || lower(http.request.uri) contains \"onerror\" || lower(http.request.uri) contains \"onload\" || lower(http.request.uri) contains \"javascript\"", "min": 9, "claim": "reflected XSS in the name parameter"},
  {"filter": "http.request.method == \"POST\" && lower(urlencoded-form.value) contains \"<\"", "min": 5, "claim": "stored XSS in the guestbook body"},
  {"filter": "http.response.code == 200", "min": 14}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 150 frames (1..10000)
- PASS 'http.request' matches 14 frame(s), expected 14..∞
- PASS 'lower(http.request.uri) contains "%3cscript" || lower(http.request.uri) contains "onerror" || lower(http.request.uri) contains "onload" || lower(http.request.uri) contains "javascript"' matches 9 frame(s), expected 9..∞ [claim: reflected XSS in the name parameter]
- PASS 'http.request.method == "POST" && lower(urlencoded-form.value) contains "<"' matches 5 frame(s), expected 5..∞ [claim: stored XSS in the guestbook body]
- PASS 'http.response.code == 200' matches 14 frame(s), expected 14..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-xss"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-xss.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack-xss.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- **Command:** `cyberlab run <lab> attack-xss`
- **Environment:** `MODE=attack-xss`, `PCAP=attack-xss`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-xss.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack-xss.jsonl` |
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

Generator output (last 14 lines of [`attack-xss.generator.log`](attack-xss.generator.log)):

```text
xss-r-1: 200
xss-r-2: 200
xss-r-3: 200
xss-r-4: 200
xss-r-5: 200
xss-r-6: 200
xss-r-7: 200
xss-r-8: 200
xss-r-9: 200
xss-s-1: 200
xss-s-2: 200
xss-s-3: 200
xss-s-4: 200
xss-s-5: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-webattack`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-xss` with the copy as `<lab-dir>`. It regenerates `out/attack-xss.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
