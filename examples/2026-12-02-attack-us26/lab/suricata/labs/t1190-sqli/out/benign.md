# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:24:09Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Numeric ids, an apostrophe in a name, the words union/select apart, normal form POSTs; rules 1092010 and 1092011 stay silent.

| | |
|---|---|
| Mission | Traces of SQL injection against the DVWA SQL Injection module (GET and POST id) and of normal DVWA use, for Suricata rules 1092010 and 1092011 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Lab | `t1190-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:24:07Z |
| Frames | 126 (ether, pcap) |
| Duration | 2.214371 seconds (first packet 2026-12-02 20:24:00.516432 UTC) |
| Size | 15762 bytes |
| SHA-256 | `b8a93699c69507a1f126ea64a7404ecb870ad07459bfd7f46d40bc1c9a8b43c8` |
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
  n0 -- "75 frames" --> n1
  n1 -- "51 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `0e:2d:cf:0e:14:41` | `generator` (`python:3.12-slim`) | 75 | 51 | Docker, while the lab ran |
| Server | `172.22.0.1` | `8e:4d:02:27:24:b6` | `victim` (`nginx:1.27-alpine`) | 51 | 75 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (https://attack.mitre.org/techniques/T1190/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (https://capec.mitre.org/data/definitions/66.html, fetched 2026-12-02 |
| Weakness (CWE) | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | (not checked) |

> Entries marked *not checked* could not be opened at their official source when the brief was written: confirm them before relying on them.

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** CAPEC-66 and the DVWA SQL Injection module (vulnerabilities/sqli, parameter id, GET at low security and POST at medium) → the lab sends classic tautology, UNION, time-based and comment-terminated injections as DVWA would receive them

## What it contains

- **Protocol:** HTTP over TCP 80 (cleartext)
- **Made for:** suricata-rule-generator (unattended, issue #91 benchmark): test_rule.sh --attack/--benign per rule, suricata.sh probe
- **Mission scope:** SQL injection in HTTP request parameters (URI query and form body) against a web server, for Suricata SQLi rules
- **Requested:** 2026-12-02: benign.pcap expectation corrected from 13 to 12 requests (the brief miscounted: the benign payload file holds 12 requests); trace regenerated
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-post.pcap, benign.pcap

### Exchange

30 of 126 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 54300 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /vulnerabilities/sqli/?id=1#amp;Submit=Submit HTTP/1…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 54302 → 80 [SYN]
  p0->>p1: [14] 0.201 s HTTP GET /vulnerabilities/sqli/?id=2#amp;Submit=Submit HTTP/…
  p1-->>p0: [16] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.403 s TCP 54312 → 80 [SYN]
  p0->>p1: [24] 0.403 s HTTP GET /vulnerabilities/sqli/?id=3#amp;Submit=Submit HTTP/…
  p1-->>p0: [26] 0.403 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.604 s TCP 54322 → 80 [SYN]
  p0->>p1: [34] 0.604 s HTTP GET /vulnerabilities/sqli/?id=4#amp;Submit=Submit HTTP/…
  p1-->>p0: [36] 0.604 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.805 s TCP 54326 → 80 [SYN]
  p0->>p1: [44] 0.805 s HTTP GET /vulnerabilities/sqli/?id=5#amp;Submit=Submit HTTP/…
  p1-->>p0: [46] 0.806 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.007 s TCP 54336 → 80 [SYN]
  p0->>p1: [54] 1.007 s HTTP GET /search?q=O#37;27Brien+and+O#37;27Neil HTTP/1.1
  p1-->>p0: [56] 1.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.208 s TCP 54350 → 80 [SYN]
  p0->>p1: [64] 1.208 s HTTP GET /search?q=trade+union+members+select+a+leader H…
  p1-->>p0: [66] 1.208 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.409 s TCP 54362 → 80 [SYN]
  p0->>p1: [74] 1.409 s HTTP GET /shop?sort=price#amp;order=desc HTTP/1.1
  p1-->>p0: [76] 1.409 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 1.610 s TCP 54376 → 80 [SYN]
  p0->>p1: [84] 1.610 s HTTP GET /index.php HTTP/1.1
  p1-->>p0: [86] 1.610 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 1.811 s TCP 54386 → 80 [SYN]
  p0->>p1: [94] 1.811 s TCP POST /login.php HTTP/1.1
  p0->>p1: [96] 1.811 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  Note over p0,p1: 96 more frame(s) not drawn, 87 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2"]
  y-axis "frames"
  bar [10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 12, 0, 12, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 102
  "HTTP" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:126 bytes:13722
  ip                                     frames:126 bytes:13722
    tcp                                  frames:126 bytes:13722
      http                               frames:24 bytes:5916
        data                             frames:12 bytes:2760
        urlencoded-form                  frames:3 bytes:353
          tcp.segments                   frames:3 bytes:353
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                51 5430 bytes      75 8292 bytes     126 13 kB         0.000000000         2.2144
```

Packets (first 40 of 126) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 54300 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760085914 TSecr=0 WS=128
    2   0.000020   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54300 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076422554 TSecr=2760085914 WS=128
    3   0.000042   172.22.0.2 → 172.22.0.1   TCP 66 54300 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760085915 TSecr=4076422554
    4   0.000218   172.22.0.2 → 172.22.0.1   HTTP 317 GET /vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1 
    5   0.000230   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54300 [ACK] Seq=1 Ack=252 Win=65024 Len=0 TSval=4076422554 TSecr=2760085915
    6   0.000336   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000349   172.22.0.2 → 172.22.0.1   TCP 66 54300 → 80 [ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760085915 TSecr=4076422554
    8   0.000517   172.22.0.2 → 172.22.0.1   TCP 66 54300 → 80 [FIN, ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760085915 TSecr=4076422554
    9   0.000551   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54300 [FIN, ACK] Seq=165 Ack=253 Win=65024 Len=0 TSval=4076422554 TSecr=2760085915
   10   0.000580   172.22.0.2 → 172.22.0.1   TCP 66 54300 → 80 [ACK] Seq=253 Ack=166 Win=64128 Len=0 TSval=2760085915 TSecr=4076422554
   11   0.201053   172.22.0.2 → 172.22.0.1   TCP 74 54302 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760086116 TSecr=0 WS=128
   12   0.201073   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54302 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076422755 TSecr=2760086116 WS=128
   13   0.201086   172.22.0.2 → 172.22.0.1   TCP 66 54302 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760086116 TSecr=4076422755
   14   0.201121   172.22.0.2 → 172.22.0.1   HTTP 317 GET /vulnerabilities/sqli/?id=2&Submit=Submit HTTP/1.1 
   15   0.201126   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54302 [ACK] Seq=1 Ack=252 Win=65024 Len=0 TSval=4076422755 TSecr=2760086116
   16   0.201252   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   17   0.201277   172.22.0.2 → 172.22.0.1   TCP 66 54302 → 80 [ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086116 TSecr=4076422755
   18   0.201434   172.22.0.2 → 172.22.0.1   TCP 66 54302 → 80 [FIN, ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086116 TSecr=4076422755
   19   0.201458   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54302 [FIN, ACK] Seq=165 Ack=253 Win=65024 Len=0 TSval=4076422755 TSecr=2760086116
   20   0.201468   172.22.0.2 → 172.22.0.1   TCP 66 54302 → 80 [ACK] Seq=253 Ack=166 Win=64128 Len=0 TSval=2760086116 TSecr=4076422755
   21   0.403093   172.22.0.2 → 172.22.0.1   TCP 74 54312 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760086318 TSecr=0 WS=128
   22   0.403116   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54312 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076422957 TSecr=2760086318 WS=128
   23   0.403132   172.22.0.2 → 172.22.0.1   TCP 66 54312 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760086318 TSecr=4076422957
   24   0.403175   172.22.0.2 → 172.22.0.1   HTTP 317 GET /vulnerabilities/sqli/?id=3&Submit=Submit HTTP/1.1 
   25   0.403181   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54312 [ACK] Seq=1 Ack=252 Win=65024 Len=0 TSval=4076422957 TSecr=2760086318
   26   0.403299   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   27   0.403324   172.22.0.2 → 172.22.0.1   TCP 66 54312 → 80 [ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086318 TSecr=4076422957
   28   0.403492   172.22.0.2 → 172.22.0.1   TCP 66 54312 → 80 [FIN, ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086318 TSecr=4076422957
   29   0.403520   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54312 [FIN, ACK] Seq=165 Ack=253 Win=65024 Len=0 TSval=4076422957 TSecr=2760086318
   30   0.403542   172.22.0.2 → 172.22.0.1   TCP 66 54312 → 80 [ACK] Seq=253 Ack=166 Win=64128 Len=0 TSval=2760086318 TSecr=4076422957
   31   0.604179   172.22.0.2 → 172.22.0.1   TCP 74 54322 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760086519 TSecr=0 WS=128
   32   0.604203   172.22.0.1 → 172.22.0.2   TCP 74 80 → 54322 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076423158 TSecr=2760086519 WS=128
   33   0.604223   172.22.0.2 → 172.22.0.1   TCP 66 54322 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760086519 TSecr=4076423158
   34   0.604267   172.22.0.2 → 172.22.0.1   HTTP 317 GET /vulnerabilities/sqli/?id=4&Submit=Submit HTTP/1.1 
   35   0.604273   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54322 [ACK] Seq=1 Ack=252 Win=65024 Len=0 TSval=4076423158 TSecr=2760086519
   36   0.604414   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   37   0.604431   172.22.0.2 → 172.22.0.1   TCP 66 54322 → 80 [ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086519 TSecr=4076423158
   38   0.604608   172.22.0.2 → 172.22.0.1   TCP 66 54322 → 80 [FIN, ACK] Seq=252 Ack=165 Win=64128 Len=0 TSval=2760086519 TSecr=4076423158
   39   0.604632   172.22.0.1 → 172.22.0.2   TCP 66 80 → 54322 [FIN, ACK] Seq=165 Ack=253 Win=65024 Len=0 TSval=4076423158 TSecr=2760086519
   40   0.604649   172.22.0.2 → 172.22.0.1   TCP 66 54322 → 80 [ACK] Seq=253 Ack=166 Win=64128 Len=0 TSval=2760086519 TSecr=4076423158
… 86 more
```

</details>

## Mechanism: Mechanism

Who is who:
- generator: the attacker's browser or script, sending DVWA requests
- victim: web server (nginx standing in for DVWA)

DVWA builds its SQL query from the id parameter without escaping. The attacker closes the quoted value and appends SQL: a tautology (' or '1'='1), a UNION SELECT that returns other tables, a time delay (sleep), and a comment (#, -- ) to cut the rest of the query.

```mermaid
sequenceDiagram
  participant G as generator (attacker)
  participant V as victim (web app)
  G->>V: GET /vulnerabilities/sqli/?id=1%27+union+select+...
  V-->>G: 200 OK
  G->>V: POST /vulnerabilities/sqli/ id=1+union+select+...
  V-->>G: 200 OK
```

### In this trace

Normal ids, look-alike words and names, form POSTs.

```mermaid
flowchart LR
  U[user] -->|GET id=1..5, searches, POST forms| V[victim]
```

### References

- T1190 Exploit Public-Facing Application: https://attack.mitre.org/techniques/T1190/
- CAPEC-66 SQL Injection: https://capec.mitre.org/data/definitions/66.html
- DVWA: https://github.com/digininja/DVWA

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 12},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"%27\"", "min": 1, "claim": "look-alike: a name with an apostrophe"},
  {"filter": "lower(http.request.uri) contains \"sleep\" || lower(http.request.uri) contains \"information_schema\" || http.request.uri contains \"%23\"", "max": 0, "claim": "none of the attack markers"},
  {"filter": "http.request.method == \"POST\"", "min": 3},
  {"filter": "http.response.code == 200", "min": 12}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 126 frames (1..10000)
- PASS 'http.request' matches 12 frame(s), expected 12..∞
- PASS 'http' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "%27"' matches 1 frame(s), expected 1..∞ [claim: look-alike: a name with an apostrophe]
- PASS 'lower(http.request.uri) contains "sleep" || lower(http.request.uri) contains "information_schema" || http.request.uri contains "%23"' matches 0 frame(s), expected 0..0 [claim: none of the attack markers]
- PASS 'http.request.method == "POST"' matches 3 frame(s), expected 3..∞
- PASS 'http.response.code == 200' matches 12 frame(s), expected 12..∞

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

- **Generator:** lab — HTTP framing and parsing by a real server stack (nginx), stdlib client
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client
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
| [`docker-compose.yml`](../docker-compose.yml) | `6d4b7d7987d7f409…` | same |
| [`nginx.conf`](../nginx.conf) | `99e080523ec8d94a…` | same |
| [`payloads/attack-post.jsonl`](../payloads/attack-post.jsonl) | `5af3b22538d7ca15…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `a8bab890391a69d3…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `a0b8090684278e7c…` | same |

Generator output (last 12 lines of [`benign.generator.log`](benign.generator.log)):

```text
id-1: 200
id-2: 200
id-3: 200
id-4: 200
id-5: 200
apostrophe-name: 200
words: 200
order: 200
home: 200
login: 200
form: 200
comment: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1190-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
