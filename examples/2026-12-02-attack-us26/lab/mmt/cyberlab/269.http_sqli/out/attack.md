# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:37:47Z; regenerate with: cyberlab doc <lab> attack.pcap -->

14 injection requests, GET and POST, plain, comment-obfuscated and double-encoded; rule 269: SQL structure in the decoded request line or body, fires on every request.

| | |
|---|---|
| Mission | SQL injection requests against DVWA's sqli pages, and normal DVWA use plus near-miss searches to the same server, for MMT rule 269 |
| Standards | [T1190](https://attack.mitre.org/techniques/T1190/), [CAPEC-66](https://capec.mitre.org/data/definitions/66.html) |
| Lab | `269.http_sqli` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:37:45Z |
| Frames | 144 (ether, pcap) |
| Duration | 2.623082 seconds (first packet 2026-12-02 20:37:37.120271 UTC) |
| Size | 21253 bytes |
| SHA-256 | `de1df6ac9007c960a89fd9942d281ae6650de1d1b663487dc7143c65497c8e75` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.24.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.24.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.24.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.24.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "72 frames" --> n1
  n1 -- "72 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `0e:7f:3a:8e:24:ea` | `generator` (`python:3.12-slim`) | 72 | 72 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `3a:16:58:5c:08:bc` | `victim` (`nginx:1.27-alpine`) | 72 | 72 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 144 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 58950 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27+or+#37;271#37;27#37;3…
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.202 s TCP 58960 → 80 [SYN]
  p0->>p1: [14] 0.202 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27+or+1#37;3D1#37;23…
  p1-->>p0: [16] 0.202 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.404 s TCP 58972 → 80 [SYN]
  p0->>p1: [24] 0.404 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27+union+selec…
  p1-->>p0: [26] 0.404 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.608 s TCP 58980 → 80 [SYN]
  p0->>p1: [34] 0.608 s HTTP GET /dvwa/vulnerabilities/sqli/?id=#37;25#37;27+or+0#37;3D0+…
  p1-->>p0: [36] 0.609 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.810 s TCP 58994 → 80 [SYN]
  p0->>p1: [44] 0.810 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27+order+by+3#37;…
  p1-->>p0: [46] 0.810 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 1.011 s TCP 59002 → 80 [SYN]
  p0->>p1: [54] 1.011 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27+union+selec…
  p1-->>p0: [56] 1.012 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 1.213 s TCP 59006 → 80 [SYN]
  p0->>p1: [64] 1.213 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;27#37;2F**#37;2FUNIO…
  p1-->>p0: [66] 1.213 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.414 s TCP 59008 → 80 [SYN]
  p0->>p1: [74] 1.414 s HTTP GET /dvwa/vulnerabilities/sqli/?id=1#37;2527#37;2520or#37;25…
  p1-->>p0: [76] 1.414 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 1.616 s TCP 59024 → 80 [SYN]
  p0->>p1: [84] 1.616 s TCP POST /dvwa/vulnerabilities/sqli/ HTTP/1.1
  p0->>p1: [86] 1.616 s HTTP POST /dvwa/vulnerabilities/sqli/ HTTP/1.1  (applica…
  p1-->>p0: [88] 1.616 s HTTP HTTP/1.1 200 OK
  p0->>p1: [93] 1.817 s TCP 59030 → 80 [SYN]
  p0->>p1: [96] 1.817 s TCP POST /dvwa/vulnerabilities/sqli/ HTTP/1.1
  Note over p0,p1: 114 more frame(s) not drawn, 100 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6"]
  y-axis "frames"
  bar [10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 10, 0, 12, 0, 12, 0, 10, 0, 10, 0, 10, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 116
  "HTTP" : 28
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:144 bytes:18925
  ip                                     frames:144 bytes:18925
    tcp                                  frames:144 bytes:18925
      http                               frames:28 bytes:10063
        data                             frames:14 bytes:3150
        urlencoded-form                  frames:2 bytes:236
          tcp.segments                   frames:2 bytes:236
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1                72 7090 bytes      72 11 kB         144 18 kB         0.000000000         2.6231
```

Packets (first 40 of 144) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 58950 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195295716 TSecr=0 WS=128
    2   0.000021   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58950 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135882172 TSecr=3195295716 WS=128
    3   0.000041   172.24.0.2 → 172.24.0.1   TCP 66 58950 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195295716 TSecr=135882172
    4   0.000099   172.24.0.2 → 172.24.0.1   HTTP 527 GET /dvwa/vulnerabilities/sqli/?id=1%27+or+%271%27%3D%271&Submit=Submit HTTP/1.1 
    5   0.000108   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58950 [ACK] Seq=1 Ack=462 Win=64768 Len=0 TSval=135882172 TSecr=3195295716
    6   0.000222   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
    7   0.000240   172.24.0.2 → 172.24.0.1   TCP 66 58950 → 80 [ACK] Seq=462 Ack=160 Win=64128 Len=0 TSval=3195295717 TSecr=135882173
    8   0.000275   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58950 [FIN, ACK] Seq=160 Ack=462 Win=64768 Len=0 TSval=135882173 TSecr=3195295717
    9   0.001187   172.24.0.2 → 172.24.0.1   TCP 66 58950 → 80 [FIN, ACK] Seq=462 Ack=161 Win=64128 Len=0 TSval=3195295718 TSecr=135882173
   10   0.001201   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58950 [ACK] Seq=161 Ack=463 Win=64768 Len=0 TSval=135882174 TSecr=3195295718
   11   0.202103   172.24.0.2 → 172.24.0.1   TCP 74 58960 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195295918 TSecr=0 WS=128
   12   0.202133   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58960 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135882374 TSecr=3195295918 WS=128
   13   0.202166   172.24.0.2 → 172.24.0.1   TCP 66 58960 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195295919 TSecr=135882374
   14   0.202230   172.24.0.2 → 172.24.0.1   HTTP 521 GET /dvwa/vulnerabilities/sqli/?id=1%27+or+1%3D1%23&Submit=Submit HTTP/1.1 
   15   0.202238   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58960 [ACK] Seq=1 Ack=456 Win=64768 Len=0 TSval=135882375 TSecr=3195295919
   16   0.202365   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   17   0.202388   172.24.0.2 → 172.24.0.1   TCP 66 58960 → 80 [ACK] Seq=456 Ack=160 Win=64128 Len=0 TSval=3195295919 TSecr=135882375
   18   0.202429   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58960 [FIN, ACK] Seq=160 Ack=456 Win=64768 Len=0 TSval=135882375 TSecr=3195295919
   19   0.202646   172.24.0.2 → 172.24.0.1   TCP 66 58960 → 80 [FIN, ACK] Seq=456 Ack=161 Win=64128 Len=0 TSval=3195295919 TSecr=135882375
   20   0.202665   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58960 [ACK] Seq=161 Ack=457 Win=64768 Len=0 TSval=135882375 TSecr=3195295919
   21   0.403731   172.24.0.2 → 172.24.0.1   TCP 74 58972 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195296120 TSecr=0 WS=128
   22   0.403772   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58972 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135882576 TSecr=3195296120 WS=128
   23   0.403808   172.24.0.2 → 172.24.0.1   TCP 66 58972 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195296120 TSecr=135882576
   24   0.403882   172.24.0.2 → 172.24.0.1   HTTP 553 GET /dvwa/vulnerabilities/sqli/?id=1%27+union+select+user%2C+password+from+users%23&Submit=Submit HTTP/1.1 
   25   0.403894   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58972 [ACK] Seq=1 Ack=488 Win=64768 Len=0 TSval=135882576 TSecr=3195296120
   26   0.404063   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   27   0.404095   172.24.0.2 → 172.24.0.1   TCP 66 58972 → 80 [ACK] Seq=488 Ack=160 Win=64128 Len=0 TSval=3195296120 TSecr=135882576
   28   0.404173   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58972 [FIN, ACK] Seq=160 Ack=488 Win=64768 Len=0 TSval=135882577 TSecr=3195296120
   29   0.404440   172.24.0.2 → 172.24.0.1   TCP 66 58972 → 80 [FIN, ACK] Seq=488 Ack=161 Win=64128 Len=0 TSval=3195296121 TSecr=135882577
   30   0.404458   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58972 [ACK] Seq=161 Ack=489 Win=64768 Len=0 TSval=135882577 TSecr=3195296121
   31   0.608306   172.24.0.2 → 172.24.0.1   TCP 74 58980 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3195296325 TSecr=0 WS=128
   32   0.608335   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58980 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135882781 TSecr=3195296325 WS=128
   33   0.608360   172.24.0.2 → 172.24.0.1   TCP 66 58980 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3195296325 TSecr=135882781
   34   0.608423   172.24.0.2 → 172.24.0.1   HTTP 559 GET /dvwa/vulnerabilities/sqli/?id=%25%27+or+0%3D0+union+select+null%2C+version%28%29+%23&Submit=Submit HTTP/1.1 
   35   0.608432   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58980 [ACK] Seq=1 Ack=494 Win=64768 Len=0 TSval=135882781 TSecr=3195296325
   36   0.608624   172.24.0.1 → 172.24.0.2   HTTP 225 HTTP/1.1 200 OK 
   37   0.608670   172.24.0.2 → 172.24.0.1   TCP 66 58980 → 80 [ACK] Seq=494 Ack=160 Win=64128 Len=0 TSval=3195296325 TSecr=135882781
   38   0.608717   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58980 [FIN, ACK] Seq=160 Ack=494 Win=64768 Len=0 TSval=135882781 TSecr=3195296325
   39   0.608916   172.24.0.2 → 172.24.0.1   TCP 66 58980 → 80 [FIN, ACK] Seq=494 Ack=161 Win=64128 Len=0 TSval=3195296325 TSecr=135882781
   40   0.608936   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58980 [ACK] Seq=161 Ack=495 Win=64768 Len=0 TSval=135882781 TSecr=3195296325
… 104 more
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
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 14 requests, 0.2 s apart
    A->>V: GET sqli or sqli_blind with id holding SQL, or POST id at medium
    V->>A: 200 ok
  end
```

Expected verdict: rule 269 fires on each of the 14 requests. Real capture.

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
  {"filter": "http.request", "min": 14, "claim": "14 injection requests"},
  {"filter": "http.request.uri contains \"union\" || http.request.uri contains \"UNION\" || http.file_data contains \"union\"", "min": 5, "claim": "UNION-based variants"},
  {"filter": "http.request.method == \"POST\"", "min": 2, "claim": "medium-level POST variants"},
  {"filter": "http.request.uri contains \"SLEEP\"", "min": 1, "claim": "time-based blind variant"},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 144 frames (1..10000)
- PASS 'http.request' matches 14 frame(s), expected 14..∞ [claim: 14 injection requests]
- PASS 'http.request.uri contains "union" || http.request.uri contains "UNION" || http.file_data contains "union"' matches 6 frame(s), expected 5..∞ [claim: UNION-based variants]
- PASS 'http.request.method == "POST"' matches 2 frame(s), expected 2..∞ [claim: medium-level POST variants]
- PASS 'http.request.uri contains "SLEEP"' matches 1 frame(s), expected 1..∞ [claim: time-based blind variant]
- PASS 'http' matches 28 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real HTTP client and server produce the request framing (request line, headers and body in one segment); payload values come from the sources above
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running web_client.py (stdlib, Firefox 57 headers, DVWA cookie)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/web_client.py victim /lab/payloads/attack.jsonl` |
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

Generator output (last 14 lines of [`attack.generator.log`](attack.generator.log)):

```text
low-quote-or: 200
low-tautology-hash: 200
low-union-users: 200
low-union-version: 200
low-order-by: 200
low-schema: 200
low-comments: 200
low-double-encoded: 200
medium-post-numeric: 200
medium-post-boolean: 200
blind-sleep: 200
blind-boolean: 200
sqlmap-error-based: 200
sqlmap-union-null: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`269.http_sqli`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
