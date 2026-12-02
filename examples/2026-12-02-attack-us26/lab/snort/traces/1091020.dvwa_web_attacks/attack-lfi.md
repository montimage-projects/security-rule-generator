# attack-lfi.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:12:39Z; regenerate with: cyberlab doc <lab> attack-lfi.pcap -->

3 file-inclusion URLs on vulnerabilities/fi/?page= (../ traversal to /etc/passwd, absolute /etc/passwd, php://filter); rule 1091023 (traversal or local-file scheme in URI) fires.

| | |
|---|---|
| Mission | Produce DVWA web-application attack traces driven by a real browser through Selenium (brute force, OS command injection, reflected and stored XSS, file inclusion) and a benign Selenium browsing trace |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `1091020.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:52:43Z |
| Frames | 109 (ether, pcap) |
| Duration | 8.122343 seconds (first packet 2026-12-02 20:52:20.920874 UTC) |
| Size | 63262 bytes |
| SHA-256 | `132d10420081b2e524add37e11122c75cb7d4278caba96c11b32ef82c87ea796` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7"]
  end
  n0 -- "67 frames" --> n1
  n1 -- "42 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `02:64:30:26:db:22` | `generator` (built from `generator-image/`) | 67 | 42 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `b2:a8:ca:5e:e3:3e` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 42 | 67 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1210](https://attack.mitre.org/techniques/T1210/) | Exploitation of Remote Services (attack.mitre.org/techniques/T1210/, fetched 2026-12-02 |
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (fetched 2026-12-02 |
| Attack pattern (CAPEC) | [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) | Cross-Site Scripting |
| Attack pattern (CAPEC) | [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) | OS Command Injection |
| Attack pattern (CAPEC) | [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) | Path Traversal |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | Password Brute Forcing (each fetched 2026-12-02 with fetch_intel.py |
| Other | — | the dataset label) |
| Other | — | DVWA is a public-facing web application) |
| Other | — | see rulegen/snort.md) |
| Other | — | no CVE (DVWA is deliberately vulnerable) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA module sources (vulnerabilities/brute, exec, xss_r, xss_s, fi; low.php of each) → a Selenium 4 script drives headless Chromium the way a person would: fills the forms and clicks the buttons (brute-force login form, ping form, name form, guestbook) or types the URL (file inclusion), on security level "low".

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091020, 1091021, 1091022, 1091023, 1091024; snort.sh probe http_inspect
- **Mission scope:** web-application attacks against DVWA's vulnerable modules over cleartext HTTP (TCP 80), sent through a Selenium-driven headless Chromium, for Snort 3 rules sids 1091020-1091024 (issue #91, T1210 "Web application attack", tools "DVWA, In-house selenium framework")
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1210 → attack-brute.pcap, attack-cmdi.pcap, attack-xss.pcap, attack-lfi.pcap, benign.pcap

### Exchange

30 of 109 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 53570 → 80 [SYN]
  p0->>p1: [4] 0.005 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.007 s TCP 53584 → 80 [SYN]
  p1-->>p0: [9] 0.011 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.027 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p0->>p1: [12] 0.027 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [14] 0.027 s HTTP HTTP/1.1 200 OK  (text/css)
  p1-->>p0: [15] 0.028 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.028 s TCP 80 → 53584 [PSH, ACK]
  p1-->>p0: [19] 0.028 s TCP 80 → 53584 [PSH, ACK]
  p1-->>p0: [21] 0.028 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.050 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.055 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [26] 0.064 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [27] 0.066 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.071 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p0->>p1: [31] 0.072 s TCP 53596 → 80 [SYN]
  p1-->>p0: [34] 0.072 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [35] 0.072 s TCP 53600 → 80 [SYN]
  p0->>p1: [38] 0.072 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.072 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.072 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.073 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.073 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.073 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.074 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.074 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.194 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.211 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.213 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 79 more frame(s) not drawn, 57 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8"]
  y-axis "frames"
  bar [58, 0, 0, 0, 0, 0, 0, 9, 6, 6, 9, 0, 12, 0, 3, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 65
  "HTTP" : 44
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:109 bytes:61494
  ip                                     frames:109 bytes:61494
    tcp                                  frames:109 bytes:61494
      http                               frames:44 bytes:48436
        data-text-lines                  frames:12 bytes:23086
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:3 bytes:2401
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                42 45 kB          67 15 kB         109 61 kB         0.000000000         8.1223
```

Packets (first 40 of 109) (`tshark -n -r attack-lfi.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 53570 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761786319 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53570 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078122958 TSecr=2761786319 WS=128
    3   0.000043   172.22.0.2 → 172.22.0.1   TCP 66 53570 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761786319 TSecr=4078122958
    4   0.005138   172.22.0.2 → 172.22.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.005181   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53570 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4078122963 TSecr=2761786324
    6   0.007404   172.22.0.2 → 172.22.0.1   TCP 74 53584 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761786326 TSecr=0 WS=128
    7   0.007438   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53584 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078122965 TSecr=2761786326 WS=128
    8   0.007464   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761786326 TSecr=4078122965
    9   0.010759   172.22.0.1 → 172.22.0.2   HTTP 1257 HTTP/1.1 200 OK  (text/html)
   10   0.010800   172.22.0.2 → 172.22.0.1   TCP 66 53570 → 80 [ACK] Seq=439 Ack=1192 Win=67072 Len=0 TSval=2761786330 TSecr=4078122969
   11   0.027032   172.22.0.2 → 172.22.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.027212   172.22.0.2 → 172.22.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   13   0.027250   172.22.0.1 → 172.22.0.2   TCP 66 80 → 53584 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=4078122985 TSecr=2761786346
   14   0.027437   172.22.0.1 → 172.22.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   15   0.027684   172.22.0.1 → 172.22.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.027720   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=2761786347 TSecr=4078122986
   17   0.027729   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 53584 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=4078122986 TSecr=2761786346 [TCP segment of a reassembled PDU]
   18   0.027741   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=2761786347 TSecr=4078122986
   19   0.027747   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 53584 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=4078122986 TSecr=2761786346 [TCP segment of a reassembled PDU]
   20   0.027755   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=2761786347 TSecr=4078122986
   21   0.027759   172.22.0.1 → 172.22.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.027767   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=2761786347 TSecr=4078122986
   23   0.050473   172.22.0.2 → 172.22.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.054937   172.22.0.1 → 172.22.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.054972   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=2761786374 TSecr=4078123013
   26   0.063842   172.22.0.2 → 172.22.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   27   0.066272   172.22.0.1 → 172.22.0.2   HTTP 2065 HTTP/1.1 200 OK  (text/html)
   28   0.066316   172.22.0.2 → 172.22.0.1   TCP 66 53584 → 80 [ACK] Seq=1380 Ack=13081 Win=91776 Len=0 TSval=2761786385 TSecr=4078123024
   29   0.068569   172.22.0.2 → 172.22.0.1   TCP 66 53570 → 80 [ACK] Seq=823 Ack=1933 Win=69888 Len=0 TSval=2761786388 TSecr=4078122985
   30   0.071235   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.071583   172.22.0.2 → 172.22.0.1   TCP 74 53596 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761786391 TSecr=0 WS=128
   32   0.071599   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53596 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078123030 TSecr=2761786391 WS=128
   33   0.071610   172.22.0.2 → 172.22.0.1   TCP 66 53596 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761786391 TSecr=4078123030
   34   0.071654   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   35   0.071792   172.22.0.2 → 172.22.0.1   TCP 74 53600 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761786391 TSecr=0 WS=128
   36   0.071800   172.22.0.1 → 172.22.0.2   TCP 74 80 → 53600 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078123030 TSecr=2761786391 WS=128
   37   0.071807   172.22.0.2 → 172.22.0.1   TCP 66 53600 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761786391 TSecr=4078123030
   38   0.071949   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.072246   172.22.0.1 → 172.22.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.072274   172.22.0.2 → 172.22.0.1   TCP 66 53570 → 80 [ACK] Seq=1193 Ack=2748 Win=71296 Len=0 TSval=2761786391 TSecr=4078123030
… 69 more
```

</details>

## Mechanism: Web-application attacks on DVWA through Selenium (brute force, command injection, XSS, file inclusion)

**Who is who:** the attacker (or client) is the lab `generator` service, a Selenium 4 script driving headless Chromium; the victim is the `victim` service, DVWA on port 80, security level low. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (Selenium + Chromium)
  participant V as Victim (DVWA)
  A->>V: create database, log in, security=low
  A->>V: brute-force form, ping form, name form, guestbook, page parameter
  V-->>A: pages with the injected results
```

Each DVWA module at level low passes input straight to a dangerous sink: a SQL login check (brute), shell_exec (exec), the page HTML (xss_r, xss_s) and include() (fi). The Selenium script fills the forms and clicks the buttons the way a person would, so requests carry a real Chromium framing. A detector keys on the attack strings in the URI or form body and on the rate of password guesses.

### In this trace

```mermaid
sequenceDiagram
  participant A as Selenium
  participant V as DVWA
  A->>V: page=../../etc/passwd, page=/etc/passwd, page=php://filter
```

Real capture. Rule 1091023 fires.

### References

- [DVWA vulnerabilities sources](https://github.com/digininja/DVWA/tree/master/vulnerabilities) — brute, exec, xss_r, xss_s, fi low.php
- [MITRE ATT&CK T1210](https://attack.mitre.org/techniques/T1210/) — Exploitation of Remote Services (dataset label)
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/) — Exploit Public-Facing Application
- [CAPEC-63](https://capec.mitre.org/data/definitions/63.html) — Cross-Site Scripting
- [CAPEC-88](https://capec.mitre.org/data/definitions/88.html) — OS Command Injection
- [CAPEC-126](https://capec.mitre.org/data/definitions/126.html) — Path Traversal
- [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) — Password Brute Forcing

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/vulnerabilities/fi/?page=../\"", "min": 1, "claim": "traversal"},
  {"filter": "http.request.uri contains \"/vulnerabilities/fi/?page=/etc/passwd\"", "min": 1, "claim": "absolute path"},
  {"filter": "http.request.uri contains \"/vulnerabilities/fi/?page=php://filter\"", "min": 1, "claim": "php://filter"},
  {"filter": "http.file_data contains \"root:x:0:0\"", "min": 1, "claim": "file content returned"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 109 frames (1..30000)
- PASS 'http.request.uri contains "/vulnerabilities/fi/?page=../"' matches 1 frame(s), expected 1..∞ [claim: traversal]
- PASS 'http.request.uri contains "/vulnerabilities/fi/?page=/etc/passwd"' matches 1 frame(s), expected 1..∞ [claim: absolute path]
- PASS 'http.request.uri contains "/vulnerabilities/fi/?page=php://filter"' matches 1 frame(s), expected 1..∞ [claim: php://filter]
- PASS 'http.file_data contains "root:x:0:0"' matches 2 frame(s), expected 1..∞ [claim: file content returned]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-lfi"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-lfi.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack-lfi.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, resource loads) the task describes
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- **Command:** `cyberlab run <lab> attack-lfi`
- **Environment:** `MODE=attack-lfi`, `PCAP=attack-lfi`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-lfi.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091020-dvwa-web-attacks-generator:latest` | `sha256:a5f048e9895e` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `vulnerables/web-dvwa:latest` | `sha256:dae203fe1164` | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | linux/amd64 |
| base `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `bac5c1a2f268850e…` | same |
| [`gen/run.py`](../gen/run.py) | `3d7ed33759028b06…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `91a0cf83a31ae8f8…` | same |

Generator output (last 1 lines of [`attack-lfi.generator.log`](attack-lfi.generator.log)):

```text
done attack-lfi
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091020.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-lfi` with the copy as `<lab-dir>`. It regenerates `out/attack-lfi.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
