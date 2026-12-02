# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:38:02Z; regenerate with: cyberlab doc <lab> benign.pcap -->

12 normal DVWA requests (id=1..5, POST id=3) and searches with apostrophes, "select ... from", "and/or" words and an "or" filter; rule 269 stays silent.

| | |
|---|---|
| Mission | SQL injection requests against DVWA's sqli pages, and normal DVWA use plus near-miss searches to the same server, for MMT rule 269 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `269.http_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:38:01Z |
| Frames | 124 (ether, pcap) |
| Duration | 2.215088 seconds (first packet 2026-12-02 20:37:53.501922 UTC) |
| Size | 17532 bytes |
| SHA-256 | `ebf6ff77332652c4cb961f72a805a8ae3c20db4723282a8c4106c8f0a51530d2` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.24.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.24.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.24.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.24.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "62 frames" --> n1
  n1 -- "62 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `1e:d8:11:59:b7:f5` | `generator` (`python:3.12-slim`) | 62 | 62 | Docker, while the lab ran |
| Server | `172.24.0.1` | `52:0c:52:cb:4e:a9` | `victim` (`nginx:1.27-alpine`) | 62 | 62 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) | SQL Injection (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (DVWA is deliberately vulnerable |
| Other | — | no product CVE applies) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** DVWA source (https://github.com/digininja/DVWA, vulnerabilities/sqli and sqli_blind, low.php GET id and medium.php POST id) and OWASP SQL Injection (https://owasp.org/www-community/attacks/SQL_Injection) → the generator sends the documented injection forms (quote tautology, UNION SELECT, ORDER BY probing, comments, blind SLEEP and boolean, sqlmap-style error-based and UNION ALL NULL probes) in DVWA's id parameter. Departure: a static nginx stands in for DVWA (it answers 200 and runs no SQL), because the rule reads only the request

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80 (cleartext)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rule 269, probe_attrs.sh on tcp.p_payload http.uri
- **Mission scope:** SQL injection in HTTP parameters against a DVWA-shaped web server, for an mmt-security rule (issue #91, T1190)
- **Requested:** 2026-12-02: issue #91 T1190 SQLi rule 269 needs DVWA SQLi traces → attack.pcap, benign.pcap

### Exchange

30 of 124 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 51158 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#amp;Submit=Submit H…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 51166 → 80 [SYN]
  p0->>p1: [14] 0.202 s HTTP GET /dvwa/vulnerabilities/sqli/?id=2#amp;Submit=Submit …
  p1-->>p0: [16] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.403 s TCP 51170 → 80 [SYN]
  p0->>p1: [24] 0.403 s HTTP GET /dvwa/vulnerabilities/sqli/?id=5#amp;Submit=Submit …
  p1-->>p0: [26] 0.403 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.604 s TCP 51182 → 80 [SYN]
  p0->>p1: [34] 0.604 s TCP POST /dvwa/vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [36] 0.604 s HTTP POST /dvwa/vulnerabilities/sqli/ HTTP/1.1  (applica…
  p1-->>p0: [38] 0.604 s HTTP HTTP/1.1 200 OK
  p0->>p1: [43] 0.805 s TCP 51192 → 80 [SYN]
  p0->>p1: [46] 0.805 s HTTP GET /dvwa/vulnerabilities/sqli_blind/?id=4#amp;Submit=S…
  p1-->>p0: [48] 0.805 s HTTP HTTP/1.1 200 OK
  p0->>p1: [53] 1.006 s TCP 51196 → 80 [SYN]
  p0->>p1: [56] 1.006 s HTTP GET /search?q=O#37;27Reilly+books+and+more HTTP/1.1
  p1-->>p0: [58] 1.007 s HTTP HTTP/1.1 200 OK
  p0->>p1: [63] 1.208 s TCP 51198 → 80 [SYN]
  p0->>p1: [66] 1.208 s HTTP GET /search?q=select+the+best+dishes+from+our+menu …
  p1-->>p0: [68] 1.208 s HTTP HTTP/1.1 200 OK
  p0->>p1: [73] 1.409 s TCP 51206 → 80 [SYN]
  p0->>p1: [76] 1.409 s HTTP GET /search?q=rock+and+roll+or+jazz HTTP/1.1
  p1-->>p0: [78] 1.409 s HTTP HTTP/1.1 200 OK
  p0->>p1: [83] 1.610 s TCP 51214 → 80 [SYN]
  p0->>p1: [86] 1.611 s HTTP GET /profile?first=D#37;27Angelo#amp;last=Smith HTTP/1.1
  p1-->>p0: [88] 1.611 s HTTP HTTP/1.1 200 OK
  p0->>p1: [93] 1.812 s TCP 51218 → 80 [SYN]
  p0->>p1: [96] 1.812 s HTTP GET /items?filter=status#37;3D1+or+status#37;3D2#amp;order=de…
  Note over p0,p1: 94 more frame(s) not drawn, 86 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2"]
  y-axis "frames"
  bar [10, 0, 10, 0, 10, 0, 12, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 12, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 100
  "HTTP" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:124 bytes:15524
  ip                                     frames:124 bytes:15524
    tcp                                  frames:124 bytes:15524
      http                               frames:24 bytes:7788
        data                             frames:12 bytes:2700
        urlencoded-form                  frames:2 bytes:192
          tcp.segments                   frames:2 bytes:192
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                62 6096 bytes      62 9428 bytes     124 15 kB         0.000000000         2.2151
```

Packets (first 40 of 124) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 51158 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195312098 TSecr=0 WS=128
    2   0.000028   172.24.0.1 → 172.24.0.2   TCP 74 80 → 51158 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135898554 TSecr=3195312098 WS=128
    3   0.000056   172.24.0.2 → 172.24.0.1   TCP 66 51158 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195312098 TSecr=135898554
    4   0.000132   172.24.0.2 → 172.24.0.1   HTTP 506 GET /dvwa/vulnerabilities/sqli/?id=1&Submit=Submit HTTP/1.1 
    5   0.000145   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51158 [ACK] Seq=1 Ack=441 Win=64768 Len=0 TSval=135898554 TSecr=3195312098
    6   0.000256   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
    7   0.000281   172.24.0.2 → 172.24.0.1   TCP 66 51158 → 80 [ACK] Seq=441 Ack=160 Win=64128 Len=0 TSval=3195312098 TSecr=135898554
    8   0.000326   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51158 [FIN, ACK] Seq=160 Ack=441 Win=64768 Len=0 TSval=135898554 TSecr=3195312098
    9   0.000633   172.24.0.2 → 172.24.0.1   TCP 66 51158 → 80 [FIN, ACK] Seq=441 Ack=161 Win=64128 Len=0 TSval=3195312099 TSecr=135898554
   10   0.000653   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51158 [ACK] Seq=161 Ack=442 Win=64768 Len=0 TSval=135898555 TSecr=3195312099
   11   0.201466   172.24.0.2 → 172.24.0.1   TCP 74 51166 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195312299 TSecr=0 WS=128
   12   0.201491   172.24.0.1 → 172.24.0.2   TCP 74 80 → 51166 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135898755 TSecr=3195312299 WS=128
   13   0.201529   172.24.0.2 → 172.24.0.1   TCP 66 51166 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195312300 TSecr=135898755
   14   0.201593   172.24.0.2 → 172.24.0.1   HTTP 506 GET /dvwa/vulnerabilities/sqli/?id=2&Submit=Submit HTTP/1.1 
   15   0.201603   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51166 [ACK] Seq=1 Ack=441 Win=64768 Len=0 TSval=135898756 TSecr=3195312300
   16   0.201743   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   17   0.201779   172.24.0.2 → 172.24.0.1   TCP 66 51166 → 80 [ACK] Seq=441 Ack=160 Win=64128 Len=0 TSval=3195312300 TSecr=135898756
   18   0.201826   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51166 [FIN, ACK] Seq=160 Ack=441 Win=64768 Len=0 TSval=135898756 TSecr=3195312300
   19   0.202079   172.24.0.2 → 172.24.0.1   TCP 66 51166 → 80 [FIN, ACK] Seq=441 Ack=161 Win=64128 Len=0 TSval=3195312300 TSecr=135898756
   20   0.202101   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51166 [ACK] Seq=161 Ack=442 Win=64768 Len=0 TSval=135898756 TSecr=3195312300
   21   0.402817   172.24.0.2 → 172.24.0.1   TCP 74 51170 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195312501 TSecr=0 WS=128
   22   0.402845   172.24.0.1 → 172.24.0.2   TCP 74 80 → 51170 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135898957 TSecr=3195312501 WS=128
   23   0.402869   172.24.0.2 → 172.24.0.1   TCP 66 51170 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195312501 TSecr=135898957
   24   0.402920   172.24.0.2 → 172.24.0.1   HTTP 506 GET /dvwa/vulnerabilities/sqli/?id=5&Submit=Submit HTTP/1.1 
   25   0.402928   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51170 [ACK] Seq=1 Ack=441 Win=64768 Len=0 TSval=135898957 TSecr=3195312501
   26   0.403046   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   27   0.403069   172.24.0.2 → 172.24.0.1   TCP 66 51170 → 80 [ACK] Seq=441 Ack=160 Win=64128 Len=0 TSval=3195312501 TSecr=135898957
   28   0.403106   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51170 [FIN, ACK] Seq=160 Ack=441 Win=64768 Len=0 TSval=135898957 TSecr=3195312501
   29   0.403273   172.24.0.2 → 172.24.0.1   TCP 66 51170 → 80 [FIN, ACK] Seq=441 Ack=161 Win=64128 Len=0 TSval=3195312501 TSecr=135898957
   30   0.403286   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51170 [ACK] Seq=161 Ack=442 Win=64768 Len=0 TSval=135898957 TSecr=3195312501
   31   0.603915   172.24.0.2 → 172.24.0.1   TCP 74 51182 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195312702 TSecr=0 WS=128
   32   0.603943   172.24.0.1 → 172.24.0.2   TCP 74 80 → 51182 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135899158 TSecr=3195312702 WS=128
   33   0.603966   172.24.0.2 → 172.24.0.1   TCP 66 51182 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195312702 TSecr=135899158
   34   0.604016   172.24.0.2 → 172.24.0.1   TCP 557 POST /dvwa/vulnerabilities/sqli/ HTTP/1.1  [TCP segment of a reassembled PDU]
   35   0.604025   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51182 [ACK] Seq=1 Ack=492 Win=64768 Len=0 TSval=135899158 TSecr=3195312702
   36   0.604052   172.24.0.2 → 172.24.0.1   HTTP 84 POST /dvwa/vulnerabilities/sqli/ HTTP/1.1  (application/x-www-form-urlencoded)
   37   0.604059   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51182 [ACK] Seq=1 Ack=510 Win=64768 Len=0 TSval=135899158 TSecr=3195312702
   38   0.604151   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   39   0.604173   172.24.0.2 → 172.24.0.1   TCP 66 51182 → 80 [ACK] Seq=510 Ack=160 Win=64128 Len=0 TSval=3195312702 TSecr=135899158
   40   0.604190   172.24.0.1 → 172.24.0.2   TCP 66 80 → 51182 [FIN, ACK] Seq=160 Ack=510 Win=64768 Len=0 TSval=135899158 TSecr=3195312702
… 84 more
```

</details>

## Mechanism: SQL injection against DVWA (T1190)

**Who is who:** the attacker (or client) is the lab's `generator` service, running web_client.py with Firefox 57 headers and a DVWA session cookie, one TCP connection per request; the victim (or server) is the `victim` service, a static nginx 1.27 standing in for DVWA that answers 200 to every request and runs nothing. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, browser-like client)
  participant V as Victim (nginx standing in for DVWA)
  loop one request per connection
    A->>V: GET or POST to a DVWA page, the attack in a parameter
    V->>A: 200 ok
  end
```

SQL injection puts SQL grammar into a parameter that the server pastes into a query: DVWA's sqli page builds `SELECT first_name, last_name FROM users WHERE user_id = '$id'` at security low (GET) and the same without quotes at medium (POST). A quote followed by OR, a tautology like 1=1, UNION SELECT or a trailing comment changes the query. What a detector keys on: SQL structure in the decoded parameter values, which normal values (numbers, names, words) never have; rule 269 looks for it in the request line and body after decoding twice, lower-casing and removing /**/ comments. This lab sends those forms in DVWA's id parameter to a static nginx: the request bytes are real, the server runs no SQL.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 12 requests, 0.2 s apart
    C->>S: normal id values, searches with apostrophes, and-or words, select-from words
    S->>C: 200 ok
  end
```

Expected verdict: rule 269 stays silent. Real capture.

### References

- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection) — tautologies, UNION, comments
- [DVWA sqli low.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/low.php) — the injectable id parameter (GET)
- [DVWA sqli medium.php](https://github.com/digininja/DVWA/blob/master/vulnerabilities/sqli/source/medium.php) — POST id, numeric context
- [MITRE ATT&CK T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — the technique
- [CAPEC-66 SQL Injection](https://capec.mitre.org/data/definitions/66.html) — the attack pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 12},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.request.uri contains \"union\" || http.request.uri contains \"UNION\" || http.request.uri contains \"%23\"", "max": 0, "claim": "no UNION and no comment marker"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 124 frames (1..10000)
- PASS 'http.request' matches 12 frame(s), expected 12..∞
- PASS 'http' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.request.uri contains "union" || http.request.uri contains "UNION" || http.request.uri contains "%23"' matches 0 frame(s), expected 0..0 [claim: no UNION and no comment marker]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real HTTP client and server produce the request framing (request line, headers and body in one segment); payload values come from the sources above
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/web_client.py victim /lab/payloads/benign.jsonl` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `c9f4d60e34def475…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |
| [`web_client.py`](../web_client.py) | `15cefd7008a0130d…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `ac934ea9560200d3…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `d2129f88bbc384f6…` | same |

Generator output (last 12 lines of [`benign.generator.log`](benign.generator.log)):

```text
normal-id-1: 200
normal-id-2: 200
normal-id-5: 200
medium-post: 200
blind-normal: 200
search-apostrophe: 200
search-select-from: 200
search-rock-and-roll: 200
name-apostrophe: 200
filter-or: 200
comment-dash: 200
home: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`269.http_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
