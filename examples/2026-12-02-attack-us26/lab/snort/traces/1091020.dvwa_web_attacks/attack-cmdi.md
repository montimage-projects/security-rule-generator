# attack-cmdi.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:12:39Z; regenerate with: cyberlab doc <lab> attack-cmdi.pcap -->

3 POSTs to vulnerabilities/exec/ with ip=127.0.0.1 followed by ";", "&&" or "|" and a shell command; rule 1091022 (command separator + shell command in a form value) fires.

| | |
|---|---|
| Mission | Produce DVWA web-application attack traces driven by a real browser through Selenium (brute force, OS command injection, reflected and stored XSS, file inclusion) and a benign Selenium browsing trace |
| Standards | [T1210](https://attack.mitre.org/techniques/T1210/), [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-63](https://capec.mitre.org/data/definitions/63.html), [CAPEC-88](https://capec.mitre.org/data/definitions/88.html), [CAPEC-126](https://capec.mitre.org/data/definitions/126.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `1091020.dvwa_web_attacks` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:51:36Z |
| Frames | 123 (ether, pcap) |
| Duration | 18.261075 seconds (first packet 2026-12-02 20:51:03.019931 UTC) |
| Size | 71849 bytes |
| SHA-256 | `078606df93d95f44be6a9169a679a582958df31e66d079bd7f030dce85d3c0e4` |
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
  n0 -- "73 frames" --> n1
  n1 -- "50 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `0a:dc:b4:33:4a:7f` | `generator` (built from `generator-image/`) | 73 | 50 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `52:88:ab:79:ff:22` | `victim` (`vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7`) | 50 | 73 | Docker, while the lab ran |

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

30 of 123 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 46082 → 80 [SYN]
  p0->>p1: [4] 0.005 s HTTP GET /login.php HTTP/1.1
  p0->>p1: [6] 0.007 s TCP 46092 → 80 [SYN]
  p1-->>p0: [9] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.036 s HTTP GET /dvwa/css/login.css HTTP/1.1
  p1-->>p0: [12] 0.037 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [13] 0.038 s HTTP GET /dvwa/images/login_logo.png HTTP/1.1
  p1-->>p0: [15] 0.039 s TCP HTTP/1.1 200 OK
  p1-->>p0: [17] 0.039 s TCP 80 → 46092 [PSH, ACK]
  p1-->>p0: [19] 0.039 s TCP 80 → 46092 [PSH, ACK]
  p1-->>p0: [21] 0.039 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [23] 0.067 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [24] 0.068 s HTTP HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
  p0->>p1: [27] 0.089 s HTTP GET /setup.php HTTP/1.1
  p1-->>p0: [28] 0.091 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [30] 0.097 s HTTP GET /dvwa/css/main.css HTTP/1.1
  p1-->>p0: [31] 0.098 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [32] 0.098 s TCP 46098 → 80 [SYN]
  p0->>p1: [35] 0.098 s TCP 46102 → 80 [SYN]
  p0->>p1: [38] 0.098 s HTTP GET /dvwa/js/dvwaPage.js HTTP/1.1
  p1-->>p0: [39] 0.099 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [41] 0.099 s HTTP GET /dvwa/images/logo.png HTTP/1.1
  p0->>p1: [43] 0.099 s HTTP GET /dvwa/images/spanner.png HTTP/1.1
  p1-->>p0: [45] 0.099 s HTTP HTTP/1.1 200 OK  (PNG)
  p1-->>p0: [47] 0.100 s HTTP HTTP/1.1 200 OK  (PNG)
  p0->>p1: [49] 0.102 s HTTP GET /dvwa/js/add_event_listeners.js HTTP/1.1
  p1-->>p0: [50] 0.102 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.250 s HTTP POST /setup.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.271 s HTTP HTTP/1.1 302 Found
  p0->>p1: [56] 0.273 s HTTP GET /setup.php HTTP/1.1
  Note over p0,p1: 93 more frame(s) not drawn, 65 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [58, 0, 0, 9, 12, 20, 0, 0, 2, 6, 0, 0, 2, 6, 0, 0, 2, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 73
  "HTTP" : 50
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:123 bytes:69857
  ip                                     frames:123 bytes:69857
    tcp                                  frames:123 bytes:69857
      http                               frames:50 bytes:56271
        data-text-lines                  frames:15 bytes:28678
        png                              frames:4 bytes:8076
          tcp.segments                   frames:1 bytes:753
        media                            frames:3 bytes:3344
        urlencoded-form                  frames:6 bytes:4748
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                50 51 kB          73 18 kB         123 69 kB         0.000000000        18.2611
```

Packets (first 40 of 123) (`tshark -n -r attack-cmdi.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 46082 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761708418 TSecr=0 WS=128
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46082 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078045057 TSecr=2761708418 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 46082 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761708418 TSecr=4078045057
    4   0.004759   172.22.0.2 → 172.22.0.1   HTTP 504 GET /login.php HTTP/1.1 
    5   0.004808   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46082 [ACK] Seq=1 Ack=439 Win=64768 Len=0 TSval=4078045062 TSecr=2761708423
    6   0.007099   172.22.0.2 → 172.22.0.1   TCP 74 46092 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761708425 TSecr=0 WS=128
    7   0.007120   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46092 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078045064 TSecr=2761708425 WS=128
    8   0.007135   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761708425 TSecr=4078045064
    9   0.011860   172.22.0.1 → 172.22.0.2   HTTP 1258 HTTP/1.1 200 OK  (text/html)
   10   0.011901   172.22.0.2 → 172.22.0.1   TCP 66 46082 → 80 [ACK] Seq=439 Ack=1193 Win=67072 Len=0 TSval=2761708430 TSecr=4078045069
   11   0.036197   172.22.0.2 → 172.22.0.1   HTTP 450 GET /dvwa/css/login.css HTTP/1.1 
   12   0.036637   172.22.0.1 → 172.22.0.2   HTTP 807 HTTP/1.1 200 OK  (text/css)
   13   0.038064   172.22.0.2 → 172.22.0.1   HTTP 514 GET /dvwa/images/login_logo.png HTTP/1.1 
   14   0.038103   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46092 [ACK] Seq=1 Ack=449 Win=64768 Len=0 TSval=4078045095 TSecr=2761708456
   15   0.038697   172.22.0.1 → 172.22.0.2   TCP 2962 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   16   0.038728   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=449 Ack=2897 Win=69888 Len=0 TSval=2761708457 TSecr=4078045096
   17   0.038743   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 46092 [PSH, ACK] Seq=2897 Ack=449 Win=64768 Len=2896 TSval=4078045096 TSecr=2761708456 [TCP segment of a reassembled PDU]
   18   0.038754   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=449 Ack=5793 Win=75776 Len=0 TSval=2761708457 TSecr=4078045096
   19   0.038760   172.22.0.1 → 172.22.0.2   TCP 2962 80 → 46092 [PSH, ACK] Seq=5793 Ack=449 Win=64768 Len=2896 TSval=4078045096 TSecr=2761708456 [TCP segment of a reassembled PDU]
   20   0.038773   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=449 Ack=8689 Win=81536 Len=0 TSval=2761708457 TSecr=4078045096
   21   0.038777   172.22.0.1 → 172.22.0.2   HTTP 753 HTTP/1.1 200 OK  (PNG)
   22   0.038785   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=449 Ack=9376 Win=84480 Len=0 TSval=2761708457 TSecr=4078045096
   23   0.067440   172.22.0.2 → 172.22.0.1   HTTP 499 GET /favicon.ico HTTP/1.1 
   24   0.067899   172.22.0.1 → 172.22.0.2   HTTP 1772 HTTP/1.1 200 OK  (image/vnd.microsoft.icon)
   25   0.067942   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=882 Ack=11082 Win=87808 Len=0 TSval=2761708486 TSecr=4078045125
   26   0.077519   172.22.0.2 → 172.22.0.1   TCP 66 46082 → 80 [ACK] Seq=823 Ack=1934 Win=69888 Len=0 TSval=2761708496 TSecr=4078045094
   27   0.089020   172.22.0.2 → 172.22.0.1   HTTP 564 GET /setup.php HTTP/1.1 
   28   0.090914   172.22.0.1 → 172.22.0.2   HTTP 2067 HTTP/1.1 200 OK  (text/html)
   29   0.090945   172.22.0.2 → 172.22.0.1   TCP 66 46092 → 80 [ACK] Seq=1380 Ack=13083 Win=91776 Len=0 TSval=2761708509 TSecr=4078045148
   30   0.097039   172.22.0.2 → 172.22.0.1   HTTP 449 GET /dvwa/css/main.css HTTP/1.1 
   31   0.097542   172.22.0.1 → 172.22.0.2   HTTP 1511 HTTP/1.1 200 OK  (text/css)
   32   0.097673   172.22.0.2 → 172.22.0.1   TCP 74 46098 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761708516 TSecr=0 WS=128
   33   0.097690   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46098 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078045155 TSecr=2761708516 WS=128
   34   0.097703   172.22.0.2 → 172.22.0.1   TCP 66 46098 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761708516 TSecr=4078045155
   35   0.097963   172.22.0.2 → 172.22.0.1   TCP 74 46102 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761708516 TSecr=0 WS=128
   36   0.097973   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46102 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078045155 TSecr=2761708516 WS=128
   37   0.097983   172.22.0.2 → 172.22.0.1   TCP 66 46102 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761708516 TSecr=4078045155
   38   0.098169   172.22.0.2 → 172.22.0.1   HTTP 436 GET /dvwa/js/dvwaPage.js HTTP/1.1 
   39   0.098558   172.22.0.1 → 172.22.0.2   HTTP 881 HTTP/1.1 200 OK  (application/javascript)
   40   0.098593   172.22.0.2 → 172.22.0.1   TCP 66 46082 → 80 [ACK] Seq=1193 Ack=2749 Win=71296 Len=0 TSval=2761708517 TSecr=4078045156
… 83 more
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
  loop 3 payloads
    A->>V: POST ip=127.0.0.1 then separator and command
    V-->>A: ping and command output
  end
```

Real capture. Rule 1091022 fires.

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
  {"filter": "http.request.method == \"POST\" && http.request.uri == \"/vulnerabilities/exec/\"", "min": 3, "claim": "3 POSTs to the ping form"},
  {"filter": "urlencoded-form.value contains \"127.0.0.1; cat /etc/passwd\"", "min": 1, "claim": "; separator"},
  {"filter": "urlencoded-form.value contains \"127.0.0.1 && id\"", "min": 1, "claim": "&& separator"},
  {"filter": "urlencoded-form.value contains \"127.0.0.1 | uname -a\"", "min": 1, "claim": "| separator"},
  {"filter": "http.file_data contains \"root:x:0:0\"", "min": 1, "claim": "command output returned"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 123 frames (1..30000)
- PASS 'http.request.method == "POST" && http.request.uri == "/vulnerabilities/exec/"' matches 3 frame(s), expected 3..∞ [claim: 3 POSTs to the ping form]
- PASS 'urlencoded-form.value contains "127.0.0.1; cat /etc/passwd"' matches 1 frame(s), expected 1..∞ [claim: ; separator]
- PASS 'urlencoded-form.value contains "127.0.0.1 && id"' matches 1 frame(s), expected 1..∞ [claim: && separator]
- PASS 'urlencoded-form.value contains "127.0.0.1 | uname -a"' matches 1 frame(s), expected 1..∞ [claim: | separator]
- PASS 'http.file_data contains "root:x:0:0"' matches 1 frame(s), expected 1..∞ [claim: command output returned]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-cmdi"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-cmdi.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack-cmdi.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — DVWA is runnable and Selenium + Chromium produce the real browser framing (headers, cookies, resource loads) the task describes
- **Server/client:** victim vulnerables/web-dvwa (image sha256:dae203fe1164, 2018-10-12); generator built from python:3.12-slim + Debian chromium/chromium-driver + selenium 4.54.0
- **Command:** `cyberlab run <lab> attack-cmdi`
- **Environment:** `MODE=attack-cmdi`, `PCAP=attack-cmdi`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-cmdi.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | `vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091020-dvwa-web-attacks-generator:latest` | `sha256:92b6513869bf` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 1 lines of [`attack-cmdi.generator.log`](attack-cmdi.generator.log)):

```text
done attack-cmdi
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091020.dvwa_web_attacks`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-cmdi` with the copy as `<lab-dir>`. It regenerates `out/attack-cmdi.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
