# attack-cmdi.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:22:26Z; regenerate with: cyberlab doc <lab> attack-cmdi.pcap -->

8 POST /vulnerabilities/exec/ ip=<address><separator><command>; rule 1092034 fires.

| | |
|---|---|
| Mission | Traces of web application attacks on DVWA (reflected and stored XSS, login brute force over GET and POST, command injection) and of normal DVWA use, for Suricata rules 1092030-1092034 |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `t1210-webattack` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:22:25Z |
| Frames | 96 (ether, pcap) |
| Duration | 1.409429 second (first packet 2026-12-02 20:22:17.774182 UTC) |
| Size | 12059 bytes |
| SHA-256 | `1818fd8b65c81e7024381dc939d5c7b3512a6ba0496f63ba0cf382195efc99c7` |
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
  n0 -- "56 frames" --> n1
  n1 -- "40 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `a6:6a:c9:03:23:91` | `generator` (`python:3.12-slim`) | 56 | 40 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `da:f2:9d:3f:20:d5` | `victim` (`nginx:1.27-alpine`) | 40 | 56 | Docker, while the lab ran |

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

30 of 96 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 53376 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/x…
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.202 s TCP 53384 → 80 [SYN]
  p0->>p1: [16] 0.202 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [18] 0.202 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [20] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 0.403 s TCP 53398 → 80 [SYN]
  p0->>p1: [28] 0.403 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [30] 0.403 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [32] 0.403 s HTTP HTTP/1.1 200 OK
  p0->>p1: [37] 0.604 s TCP 53414 → 80 [SYN]
  p0->>p1: [40] 0.604 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [42] 0.604 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [44] 0.604 s HTTP HTTP/1.1 200 OK
  p0->>p1: [49] 0.806 s TCP 53418 → 80 [SYN]
  p0->>p1: [52] 0.806 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [54] 0.806 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [56] 0.806 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.007 s TCP 53434 → 80 [SYN]
  p0->>p1: [64] 1.007 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [66] 1.007 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [68] 1.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [73] 1.208 s TCP 53444 → 80 [SYN]
  p0->>p1: [76] 1.208 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  p0->>p1: [78] 1.208 s HTTP POST /vulnerabilities/exec/ HTTP/1.1  (application/…
  p1-->>p0: [80] 1.208 s HTTP HTTP/1.1 200 OK
  p0->>p1: [85] 1.409 s TCP 53456 → 80 [SYN]
  p0->>p1: [88] 1.409 s TCP POST /vulnerabilities/exec/ HTTP/1.1
  Note over p0,p1: 66 more frame(s) not drawn, 64 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3", "1.35", "1.4"]
  y-axis "frames"
  bar [12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 80
  "HTTP" : 16
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:96 bytes:10499
  ip                                     frames:96 bytes:10499
    tcp                                  frames:96 bytes:10499
      http                               frames:16 bytes:2675
        urlencoded-form                  frames:8 bytes:835
          tcp.segments                   frames:8 bytes:835
        data                             frames:8 bytes:1840
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                40 4016 bytes      56 6483 bytes      96 10 kB         0.000000000         1.4094
```

Packets (first 40 of 96) (`tshark -n -r attack-cmdi.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 53376 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759983172 TSecr=0 WS=128
    2   0.000023   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53376 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076319811 TSecr=2759983172 WS=128
    3   0.000039   172.22.0.2 → 172.22.0.1   TCP 66 53376 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759983172 TSecr=4076319811
    4   0.000101   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/exec/ HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000110   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53376 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076319811 TSecr=2759983172
    6   0.000140   172.22.0.2 → 172.22.0.1   HTTP 115 POST /vulnerabilities/exec/ HTTP/1.1  (application/x-www-form-urlencoded)
    7   0.000147   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53376 [ACK] Seq=1 Ack=352 Win=64896 Len=0 TSval=4076319811 TSecr=2759983172
    8   0.000258   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    9   0.000301   172.22.0.2 → 172.22.0.1   TCP 66 53376 → 80 [ACK] Seq=352 Ack=165 Win=64128 Len=0 TSval=2759983173 TSecr=4076319812
   10   0.000744   172.22.0.2 → 172.22.0.1   TCP 66 53376 → 80 [FIN, ACK] Seq=352 Ack=165 Win=64128 Len=0 TSval=2759983173 TSecr=4076319812
   11   0.000798   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53376 [FIN, ACK] Seq=165 Ack=353 Win=64896 Len=0 TSval=4076319812 TSecr=2759983173
   12   0.000845   172.22.0.2 → 172.22.0.1   TCP 66 53376 → 80 [ACK] Seq=353 Ack=166 Win=64128 Len=0 TSval=2759983173 TSecr=4076319812
   13   0.201820   172.22.0.2 → 172.22.0.1   TCP 74 53384 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759983374 TSecr=0 WS=128
   14   0.201849   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53384 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076320013 TSecr=2759983374 WS=128
   15   0.201875   172.22.0.2 → 172.22.0.1   TCP 66 53384 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759983374 TSecr=4076320013
   16   0.201943   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/exec/ HTTP/1.1  [TCP segment of a reassembled PDU]
   17   0.201954   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53384 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076320013 TSecr=2759983374
   18   0.201994   172.22.0.2 → 172.22.0.1   HTTP 102 POST /vulnerabilities/exec/ HTTP/1.1  (application/x-www-form-urlencoded)
   19   0.202001   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53384 [ACK] Seq=1 Ack=339 Win=64896 Len=0 TSval=4076320013 TSecr=2759983374
   20   0.202104   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   21   0.202130   172.22.0.2 → 172.22.0.1   TCP 66 53384 → 80 [ACK] Seq=339 Ack=165 Win=64128 Len=0 TSval=2759983374 TSecr=4076320013
   22   0.202422   172.22.0.2 → 172.22.0.1   TCP 66 53384 → 80 [FIN, ACK] Seq=339 Ack=165 Win=64128 Len=0 TSval=2759983375 TSecr=4076320013
   23   0.202511   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53384 [FIN, ACK] Seq=165 Ack=340 Win=64896 Len=0 TSval=4076320014 TSecr=2759983375
   24   0.202540   172.22.0.2 → 172.22.0.1   TCP 66 53384 → 80 [ACK] Seq=340 Ack=166 Win=64128 Len=0 TSval=2759983375 TSecr=4076320014
   25   0.402998   172.22.0.2 → 172.22.0.1   TCP 74 53398 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759983575 TSecr=0 WS=128
   26   0.403012   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53398 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076320214 TSecr=2759983575 WS=128
   27   0.403021   172.22.0.2 → 172.22.0.1   TCP 66 53398 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759983575 TSecr=4076320214
   28   0.403046   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/exec/ HTTP/1.1  [TCP segment of a reassembled PDU]
   29   0.403048   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53398 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076320214 TSecr=2759983575
   30   0.403057   172.22.0.2 → 172.22.0.1   HTTP 103 POST /vulnerabilities/exec/ HTTP/1.1  (application/x-www-form-urlencoded)
   31   0.403059   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53398 [ACK] Seq=1 Ack=340 Win=64896 Len=0 TSval=4076320214 TSecr=2759983575
   32   0.403166   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   33   0.403192   172.22.0.2 → 172.22.0.1   TCP 66 53398 → 80 [ACK] Seq=340 Ack=165 Win=64128 Len=0 TSval=2759983575 TSecr=4076320214
   34   0.403403   172.22.0.2 → 172.22.0.1   TCP 66 53398 → 80 [FIN, ACK] Seq=340 Ack=165 Win=64128 Len=0 TSval=2759983576 TSecr=4076320214
   35   0.403430   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53398 [FIN, ACK] Seq=165 Ack=341 Win=64896 Len=0 TSval=4076320215 TSecr=2759983576
   36   0.403444   172.22.0.2 → 172.22.0.1   TCP 66 53398 → 80 [ACK] Seq=341 Ack=166 Win=64128 Len=0 TSval=2759983576 TSecr=4076320215
   37   0.604038   172.22.0.2 → 172.22.0.1   TCP 74 53414 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759983776 TSecr=0 WS=128
   38   0.604063   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53414 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076320415 TSecr=2759983776 WS=128
   39   0.604083   172.22.0.2 → 172.22.0.1   TCP 66 53414 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759983776 TSecr=4076320415
   40   0.604229   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/exec/ HTTP/1.1  [TCP segment of a reassembled PDU]
… 56 more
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

8 command-injection attempts through the exec module.

```mermaid
flowchart LR
  A[attacker] -->|POST ip=addr;cmd x8| V[victim]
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
  {"filter": "http.request.method == \"POST\" && urlencoded-form.key == \"ip\"", "min": 8, "claim": "8 command-injection attempts"},
  {"filter": "urlencoded-form.value matches \"[;|&`$]\"", "min": 8, "claim": "shell separators in ip"},
  {"filter": "http.response.code == 200", "min": 8}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 96 frames (1..10000)
- PASS 'http.request.method == "POST" && urlencoded-form.key == "ip"' matches 8 frame(s), expected 8..∞ [claim: 8 command-injection attempts]
- PASS 'urlencoded-form.value matches "[;|&`$]"' matches 8 frame(s), expected 8..∞ [claim: shell separators in ip]
- PASS 'http.response.code == 200' matches 8 frame(s), expected 8..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-cmdi"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-cmdi.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-cmdi.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — brute-force rules count requests in a window, so the trace needs real request timing from a real client and server
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client (stands in for the selenium framework: same requests, not the browser's exact headers)
- **Command:** `cyberlab run <lab> attack-cmdi`
- **Environment:** `MODE=attack-cmdi`, `PCAP=attack-cmdi`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-cmdi.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack-cmdi.jsonl` |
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

Generator output (last 8 lines of [`attack-cmdi.generator.log`](attack-cmdi.generator.log)):

```text
cmdi-1: 200
cmdi-2: 200
cmdi-3: 200
cmdi-4: 200
cmdi-5: 200
cmdi-6: 200
cmdi-7: 200
cmdi-8: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1210-webattack`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-cmdi` with the copy as `<lab-dir>`. It regenerates `out/attack-cmdi.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
