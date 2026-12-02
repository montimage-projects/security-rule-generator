# attack-post.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:21:06Z; regenerate with: cyberlab doc <lab> attack-post.pcap -->

5 POST /vulnerabilities/sqli/ with id=<injection> in the form body; rule 1092011 (SQLi pattern in the url-decoded body) fires.

| | |
|---|---|
| Mission | Traces of SQL injection against the DVWA SQL Injection module (GET and POST id) and of normal DVWA use, for Suricata rules 1092010 and 1092011 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| Lab | `t1190-sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:21:05Z |
| Frames | 60 (ether, pcap) |
| Duration | 0.805505 seconds (first packet 2026-12-02 20:20:59.198620 UTC) |
| Size | 7671 bytes |
| SHA-256 | `a9a469de0876a5252e62d15dab18f8793a3b62752e69f43b4b2c73c8ffc4bc5f` |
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
  n0 -- "35 frames" --> n1
  n1 -- "25 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `52:34:f5:39:bc:56` | `generator` (`python:3.12-slim`) | 35 | 25 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `36:93:9a:36:55:f1` | `victim` (`nginx:1.27-alpine`) | 25 | 35 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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
- **Requested:** 2026-12-02: suricata-rule-generator request for issue #91 → attack.pcap, attack-post.pcap, benign.pcap

### Exchange

20 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 52462 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [6] 0.000 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/x…
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [13] 0.201 s TCP 52464 → 80 [SYN]
  p0->>p1: [16] 0.201 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [18] 0.201 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/…
  p1-->>p0: [20] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [25] 0.402 s TCP 52476 → 80 [SYN]
  p0->>p1: [28] 0.402 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [30] 0.402 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/…
  p1-->>p0: [32] 0.403 s HTTP HTTP/1.1 200 OK
  p0->>p1: [37] 0.603 s TCP 52484 → 80 [SYN]
  p0->>p1: [40] 0.604 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [42] 0.604 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/…
  p1-->>p0: [44] 0.604 s HTTP HTTP/1.1 200 OK
  p0->>p1: [49] 0.805 s TCP 52500 → 80 [SYN]
  p0->>p1: [52] 0.805 s TCP POST /vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [54] 0.805 s HTTP POST /vulnerabilities/sqli/ HTTP/1.1  (application/…
  p1-->>p0: [56] 0.805 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 40 more frame(s) not drawn, 40 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8"]
  y-axis "frames"
  bar [12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 50
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:6687
  ip                                     frames:60 bytes:6687
    tcp                                  frames:60 bytes:6687
      http                               frames:10 bytes:1797
        urlencoded-form                  frames:5 bytes:647
          tcp.segments                   frames:5 bytes:647
        data                             frames:5 bytes:1150
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                25 2510 bytes      35 4177 bytes      60 6687 bytes     0.000000000         0.8055
```

Packets (first 40 of 60) (`tshark -n -r attack-post.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 52462 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759904597 TSecr=0 WS=128
    2   0.000019   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52462 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076241236 TSecr=2759904597 WS=128
    3   0.000036   172.22.0.2 → 172.22.0.1   TCP 66 52462 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759904597 TSecr=4076241236
    4   0.000087   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/sqli/ HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000093   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52462 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076241236 TSecr=2759904597
    6   0.000117   172.22.0.2 → 172.22.0.1   HTTP 137 POST /vulnerabilities/sqli/ HTTP/1.1  (application/x-www-form-urlencoded)
    7   0.000121   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52462 [ACK] Seq=1 Ack=374 Win=64896 Len=0 TSval=4076241236 TSecr=2759904597
    8   0.000219   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
    9   0.000237   172.22.0.2 → 172.22.0.1   TCP 66 52462 → 80 [ACK] Seq=374 Ack=165 Win=64128 Len=0 TSval=2759904597 TSecr=4076241236
   10   0.000512   172.22.0.2 → 172.22.0.1   TCP 66 52462 → 80 [FIN, ACK] Seq=374 Ack=165 Win=64128 Len=0 TSval=2759904597 TSecr=4076241236
   11   0.000536   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52462 [FIN, ACK] Seq=165 Ack=375 Win=64896 Len=0 TSval=4076241236 TSecr=2759904597
   12   0.000553   172.22.0.2 → 172.22.0.1   TCP 66 52462 → 80 [ACK] Seq=375 Ack=166 Win=64128 Len=0 TSval=2759904597 TSecr=4076241236
   13   0.201236   172.22.0.2 → 172.22.0.1   TCP 74 52464 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759904798 TSecr=0 WS=128
   14   0.201256   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52464 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076241437 TSecr=2759904798 WS=128
   15   0.201275   172.22.0.2 → 172.22.0.1   TCP 66 52464 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759904798 TSecr=4076241437
   16   0.201318   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/sqli/ HTTP/1.1  [TCP segment of a reassembled PDU]
   17   0.201325   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52464 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076241437 TSecr=2759904798
   18   0.201346   172.22.0.2 → 172.22.0.1   HTTP 119 POST /vulnerabilities/sqli/ HTTP/1.1  (application/x-www-form-urlencoded)
   19   0.201351   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52464 [ACK] Seq=1 Ack=356 Win=64896 Len=0 TSval=4076241437 TSecr=2759904798
   20   0.201529   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   21   0.201545   172.22.0.2 → 172.22.0.1   TCP 66 52464 → 80 [ACK] Seq=356 Ack=165 Win=64128 Len=0 TSval=2759904798 TSecr=4076241437
   22   0.201753   172.22.0.2 → 172.22.0.1   TCP 66 52464 → 80 [FIN, ACK] Seq=356 Ack=165 Win=64128 Len=0 TSval=2759904798 TSecr=4076241437
   23   0.201776   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52464 [FIN, ACK] Seq=165 Ack=357 Win=64896 Len=0 TSval=4076241437 TSecr=2759904798
   24   0.201800   172.22.0.2 → 172.22.0.1   TCP 66 52464 → 80 [ACK] Seq=357 Ack=166 Win=64128 Len=0 TSval=2759904798 TSecr=4076241437
   25   0.402383   172.22.0.2 → 172.22.0.1   TCP 74 52476 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759904999 TSecr=0 WS=128
   26   0.402403   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52476 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076241638 TSecr=2759904999 WS=128
   27   0.402419   172.22.0.2 → 172.22.0.1   TCP 66 52476 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759904999 TSecr=4076241638
   28   0.402457   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/sqli/ HTTP/1.1  [TCP segment of a reassembled PDU]
   29   0.402463   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52476 [ACK] Seq=1 Ack=303 Win=64896 Len=0 TSval=4076241638 TSecr=2759904999
   30   0.402482   172.22.0.2 → 172.22.0.1   HTTP 107 POST /vulnerabilities/sqli/ HTTP/1.1  (application/x-www-form-urlencoded)
   31   0.402487   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52476 [ACK] Seq=1 Ack=344 Win=64896 Len=0 TSval=4076241638 TSecr=2759904999
   32   0.402575   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   33   0.402595   172.22.0.2 → 172.22.0.1   TCP 66 52476 → 80 [ACK] Seq=344 Ack=165 Win=64128 Len=0 TSval=2759904999 TSecr=4076241638
   34   0.402771   172.22.0.2 → 172.22.0.1   TCP 66 52476 → 80 [FIN, ACK] Seq=344 Ack=165 Win=64128 Len=0 TSval=2759904999 TSecr=4076241638
   35   0.402792   172.22.0.1 → 172.22.0.2   TCP 66 80 → 52476 [FIN, ACK] Seq=165 Ack=345 Win=64896 Len=0 TSval=4076241638 TSecr=2759904999
   36   0.402813   172.22.0.2 → 172.22.0.1   TCP 66 52476 → 80 [ACK] Seq=345 Ack=166 Win=64128 Len=0 TSval=2759905000 TSecr=4076241638
   37   0.603434   172.22.0.2 → 172.22.0.1   TCP 74 52484 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2759905200 TSecr=0 WS=128
   38   0.603456   172.22.0.1 → 172.22.0.2   TCP 74 80 → 52484 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076241839 TSecr=2759905200 WS=128
   39   0.603477   172.22.0.2 → 172.22.0.1   TCP 66 52484 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2759905200 TSecr=4076241839
   40   0.603520   172.22.0.2 → 172.22.0.1   TCP 368 POST /vulnerabilities/sqli/ HTTP/1.1  [TCP segment of a reassembled PDU]
… 20 more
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

5 POST requests with injections in the id form field.

```mermaid
flowchart LR
  A[attacker] -->|POST id=SQLi x5| V[victim]
```

### References

- T1190 Exploit Public-Facing Application: https://attack.mitre.org/techniques/T1190/
- CAPEC-66 SQL Injection: https://capec.mitre.org/data/definitions/66.html
- DVWA: https://github.com/digininja/DVWA

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\"", "min": 5, "claim": "id in the POST body"},
  {"filter": "lower(urlencoded-form.value) contains \"union\"", "min": 3, "claim": "UNION in the form value"},
  {"filter": "http.response.code == 200", "min": 5}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..10000)
- PASS 'http.request.method == "POST"' matches 5 frame(s), expected 5..∞ [claim: id in the POST body]
- PASS 'lower(urlencoded-form.value) contains "union"' matches 3 frame(s), expected 3..∞ [claim: UNION in the form value]
- PASS 'http.response.code == 200' matches 5 frame(s), expected 5..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-post"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-post.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-post.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — HTTP framing and parsing by a real server stack (nginx), stdlib client
- **Server/client:** victim nginx:1.27-alpine (answers 200, executes nothing; stands in for DVWA, whose responses the rules do not read); generator python:3.12-slim http.client
- **Command:** `cyberlab run <lab> attack-post`
- **Environment:** `MODE=attack-post`, `PCAP=attack-post`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-post.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack-post.jsonl` |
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

Generator output (last 5 lines of [`attack-post.generator.log`](attack-post.generator.log)):

```text
sqli-post-1: 200
sqli-post-2: 200
sqli-post-3: 200
sqli-post-4: 200
sqli-post-5: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1190-sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-post` with the copy as `<lab-dir>`. It regenerates `out/attack-post.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
