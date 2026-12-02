# benign-body.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T21:00:56Z; regenerate with: cyberlab doc <lab> benign-body.pcap -->

3 non-form bodies (JavaScript with $('#id') selectors and ||, JSON and HTML with ; and short command-like words); rules 1092011, 1092031 and 1092034 stay silent (body-rule look-alike, added after review).

| | |
|---|---|
| Mission | Traces of SQL injection against the DVWA SQL Injection module (GET and POST id) and of normal DVWA use, for Suricata rules 1092010 and 1092011 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Lab | `t1190-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T21:00:55Z |
| Frames | 36 (ether, pcap) |
| Duration | 0.403079 seconds (first packet 2026-12-02 21:00:49.179731 UTC) |
| Size | 4674 bytes |
| SHA-256 | `cf12e95de769d39996b004a2db404fb228ef47b4fb3c1ed8089b7ba99a0b7130` |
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
  n0 -- "21 frames" --> n1
  n1 -- "15 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `92:a2:f8:9d:69:24` | `generator` (`python:3.12-slim`) | 21 | 15 | Docker, while the lab ran |
| Server | `172.22.0.1` | `9a:df:eb:09:ad:1f` | `victim` (`nginx:1.27-alpine`) | 15 | 21 | Docker, while the lab ran |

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
- **Requested:** 2026-12-02: look-alike request from the rule writer (false-positive probe of the body rules) → benign-body.pcap

### Exchange

12 of 36 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 58710 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /static/upload HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP POST /static/upload HTTP/1.1  (text/javascript)
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.201 s TCP 58726 → 80 [SYN]
  p0->>p1: [16] 0.201 s TCP POST /api/notes HTTP/1.1
  p0->>p1: [18] 0.201 s HTTP/JSON POST /api/notes HTTP/1.1 , JSON (application/j…
  p1-->>p0: [20] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 0.403 s TCP 58738 → 80 [SYN]
  p0->>p1: [28] 0.403 s TCP PUT /pages/notes.html HTTP/1.1
  p0->>p1: [30] 0.403 s HTTP PUT /pages/notes.html HTTP/1.1  (text/html)
  p1-->>p0: [32] 0.403 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 24 more frame(s) not drawn, 24 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38", "0.4"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 30
  "HTTP" : 5
  "HTTP/JSON" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:36 bytes:4074
  ip                                     frames:36 bytes:4074
    tcp                                  frames:36 bytes:4074
      http                               frames:6 bytes:1223
        data-text-lines                  frames:3 bytes:591
          tcp.segments                   frames:2 bytes:376
        data                             frames:2 bytes:460
        json                             frames:1 bytes:172
          tcp.segments                   frames:1 bytes:172
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                15 1491 bytes      21 2583 bytes      36 4074 bytes     0.000000000         0.4031
```

Packets (`tshark -n -r benign-body.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 58710 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2762294578 TSecr=0 WS=128
    2   0.000017   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58710 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078631217 TSecr=2762294578 WS=128
    3   0.000033   172.22.0.2 → 172.22.0.1   TCP 66 58710 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2762294578 TSecr=4078631217
    4   0.000081   172.22.0.2 → 172.22.0.1   TCP 343 POST /static/upload HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000087   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58710 [ACK] Seq=1 Ack=278 Win=64896 Len=0 TSval=4078631217 TSecr=2762294578
    6   0.000110   172.22.0.2 → 172.22.0.1   HTTP 224 POST /static/upload HTTP/1.1  (text/javascript)
    7   0.000114   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58710 [ACK] Seq=1 Ack=436 Win=64768 Len=0 TSval=4078631217 TSecr=2762294578
    8   0.000214   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    9   0.000231   172.22.0.2 → 172.22.0.1   TCP 66 58710 → 80 [ACK] Seq=436 Ack=165 Win=64128 Len=0 TSval=2762294578 TSecr=4078631217
   10   0.000461   172.22.0.2 → 172.22.0.1   TCP 66 58710 → 80 [FIN, ACK] Seq=436 Ack=165 Win=64128 Len=0 TSval=2762294578 TSecr=4078631217
   11   0.000488   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58710 [FIN, ACK] Seq=165 Ack=437 Win=64768 Len=0 TSval=4078631217 TSecr=2762294578
   12   0.000506   172.22.0.2 → 172.22.0.1   TCP 66 58710 → 80 [ACK] Seq=437 Ack=166 Win=64128 Len=0 TSval=2762294578 TSecr=4078631217
   13   0.201277   172.22.0.2 → 172.22.0.1   TCP 74 58726 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2762294779 TSecr=0 WS=128
   14   0.201301   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58726 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078631418 TSecr=2762294779 WS=128
   15   0.201319   172.22.0.2 → 172.22.0.1   TCP 66 58726 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2762294779 TSecr=4078631418
   16   0.201368   172.22.0.2 → 172.22.0.1   TCP 340 POST /api/notes HTTP/1.1  [TCP segment of a reassembled PDU]
   17   0.201374   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58726 [ACK] Seq=1 Ack=275 Win=64896 Len=0 TSval=4078631418 TSecr=2762294779
   18   0.201396   172.22.0.2 → 172.22.0.1   HTTP/JSON 172 POST /api/notes HTTP/1.1 , JSON (application/json)
   19   0.201400   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58726 [ACK] Seq=1 Ack=381 Win=64896 Len=0 TSval=4078631418 TSecr=2762294779
   20   0.201522   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   21   0.201540   172.22.0.2 → 172.22.0.1   TCP 66 58726 → 80 [ACK] Seq=381 Ack=165 Win=64128 Len=0 TSval=2762294779 TSecr=4078631418
   22   0.201773   172.22.0.2 → 172.22.0.1   TCP 66 58726 → 80 [FIN, ACK] Seq=381 Ack=165 Win=64128 Len=0 TSval=2762294780 TSecr=4078631418
   23   0.201856   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58726 [FIN, ACK] Seq=165 Ack=382 Win=64896 Len=0 TSval=4078631419 TSecr=2762294780
   24   0.201877   172.22.0.2 → 172.22.0.1   TCP 66 58726 → 80 [ACK] Seq=382 Ack=166 Win=64128 Len=0 TSval=2762294780 TSecr=4078631419
   25   0.402562   172.22.0.2 → 172.22.0.1   TCP 74 58738 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2762294980 TSecr=0 WS=128
   26   0.402587   172.22.0.1 → 172.22.0.2   TCP 74 80 → 58738 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4078631619 TSecr=2762294980 WS=128
   27   0.402608   172.22.0.2 → 172.22.0.1   TCP 66 58738 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2762294980 TSecr=4078631619
   28   0.402655   172.22.0.2 → 172.22.0.1   TCP 338 PUT /pages/notes.html HTTP/1.1  [TCP segment of a reassembled PDU]
   29   0.402663   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58738 [ACK] Seq=1 Ack=273 Win=64896 Len=0 TSval=4078631619 TSecr=2762294980
   30   0.402691   172.22.0.2 → 172.22.0.1   HTTP 152 PUT /pages/notes.html HTTP/1.1  (text/html)
   31   0.402697   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58738 [ACK] Seq=1 Ack=359 Win=64896 Len=0 TSval=4078631620 TSecr=2762294980
   32   0.402786   172.22.0.1 → 172.22.0.2   HTTP 215 HTTP/1.1 200 OK  (text/html)
   33   0.402806   172.22.0.2 → 172.22.0.1   TCP 66 58738 → 80 [ACK] Seq=359 Ack=150 Win=64128 Len=0 TSval=2762294981 TSecr=4078631620
   34   0.403038   172.22.0.2 → 172.22.0.1   TCP 66 58738 → 80 [FIN, ACK] Seq=359 Ack=150 Win=64128 Len=0 TSval=2762294981 TSecr=4078631620
   35   0.403062   172.22.0.1 → 172.22.0.2   TCP 66 80 → 58738 [FIN, ACK] Seq=150 Ack=360 Win=64896 Len=0 TSval=4078631620 TSecr=2762294981
   36   0.403079   172.22.0.2 → 172.22.0.1   TCP 66 58738 → 80 [ACK] Seq=360 Ack=151 Win=64128 Len=0 TSval=2762294981 TSecr=4078631620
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

Three non-form bodies (JavaScript, JSON, HTML) holding quote-# selectors, ||, ; and short words like ls, id, sh: look-alikes for the body rules.

```mermaid
flowchart LR
  U[user] -->|POST JS, POST JSON, PUT HTML| V[victim]
```

### References

- T1190 Exploit Public-Facing Application: https://attack.mitre.org/techniques/T1190/
- CAPEC-66 SQL Injection: https://capec.mitre.org/data/definitions/66.html
- DVWA: https://github.com/digininja/DVWA

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 3},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.content_type == \"text/javascript\" || http.content_type == \"application/json\" || http.content_type == \"text/html\"", "min": 3, "claim": "non-form bodies"},
  {"filter": "http.file_data contains \"('#\"", "min": 2, "claim": "quote followed by # (jQuery selectors)"},
  {"filter": "http.response.code == 200", "min": 3}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 36 frames (1..10000)
- PASS 'http.request' matches 3 frame(s), expected 3..∞
- PASS 'http' matches 6 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.content_type == "text/javascript" || http.content_type == "application/json" || http.content_type == "text/html"' matches 4 frame(s), expected 3..∞ [claim: non-form bodies]
- PASS 'http.file_data contains "('#"' matches 2 frame(s), expected 2..∞ [claim: quote followed by # (jQuery selectors)]
- PASS 'http.response.code == 200' matches 3 frame(s), expected 3..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-body"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-body.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign-body.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — HTTP framing and parsing by a real server stack (nginx), stdlib client
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client
- **Command:** `cyberlab run <lab> benign-body`
- **Environment:** `MODE=benign-body`, `PCAP=benign-body`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-body.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/benign-body.jsonl` |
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
| [`payloads/benign-body.jsonl`](../payloads/benign-body.jsonl) | `f784ee64a3cf49b5…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `a0b8090684278e7c…` | same |

Generator output (last 3 lines of [`benign-body.generator.log`](benign-body.generator.log)):

```text
js: 200
json: 200
html: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1190-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-body` with the copy as `<lab-dir>`. It regenerates `out/benign-body.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
