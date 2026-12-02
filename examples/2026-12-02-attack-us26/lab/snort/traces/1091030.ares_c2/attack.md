# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:53Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Agent polls "GET /api/pop?botid=<id>&sysinfo=<os>" every second, every server reply carries "Server: Ares", 3 command results posted to /api/report (whoami, uname -a, help) (botid, output), 2 multipart uploads to /api/upload (field "uploaded": screenshot JPEG, /etc/hostname); rule 1091030 (Server: Ares) fires; rule 1091031 (pop beacon) fires; rule 1091033 (report/upload exfil) fires.

| | |
|---|---|
| Mission | Produce Ares RAT (2016 version, CherryPy server) C2 traces and a benign job-queue API trace |
| Standards | [T1203](https://attack.mitre.org/techniques/T1203/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |
| Lab | `1091030.ares_c2` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:37:54Z |
| Frames | 303 (ether, pcap) |
| Duration | 22.087646 seconds (first packet 2026-12-02 20:37:17.091910 UTC) |
| Size | 41708 bytes |
| SHA-256 | `3c08cfbedb2895283bbe161d279854a02a17b8c08f463d8efdc33bfed2630ecf` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "181 frames" --> n1
  n1 -- "122 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `42:dc:08:a5:c2:a7` | `generator` (built from `generator-image/`) | 181 | 122 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `16:31:3c:fb:98:b8` | `victim` (built from `victim-image/`) | 122 | 181 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (attack.mitre.org/techniques/T1203/, fetched 2026-12-02 |
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols (fetched 2026-12-02 |
| Other | — | the dataset label) |
| Other | — | the C2 channel itself) |
| Other | — | no CVE (Ares exploits nothing) |
| Other | — | CAPEC none found |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source at commit 65503b38406ed2b85b030a5421b2aa2feb64afc1 (2016-06-20, the last version with the keylogger and screenshot modules): server/server.py + conf/server.conf (CherryPy, "response.headers.server: Ares"), agent/python/agent.py + utils.py + modules/upload.py + modules/screenshot.py → the real server and the real agent, unmodified except: server listens on 0.0.0.0 instead of 127.0.0.1; agent SERVER_URL=http://victim:8080 and REQUEST_INTERVAL=1 s (default 10 s); PIL.ImageGrab (Windows-only) replaced by a stub returning a blank 320x200 image; an operator script logs in to the C2 web UI and queues commands (whoami, uname -a, screenshot, upload /etc/hostname). The keylogger module needs pyHook (Windows) and is not loaded by agent.py at this commit, so key logging is not exercised.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 8080 (Ares default port, cleartext)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091030, 1091031, 1091033; snort.sh probe http_inspect
- **Mission scope:** Ares Python RAT command-and-control over cleartext HTTP (TCP 8080), 2016 protocol (/api/pop, /api/report, /api/upload), for Snort 3 rules sids 1091030, 1091031, 1091033 (issue #91, T1203 "Botnet attack", tool "Ares, Screenshot and key logging")
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1203 → attack.pcap, benign.pcap

### Exchange

30 of 303 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 39652 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login HTTP/1.1
  p1-->>p0: [6] 0.007 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.013 s TCP 39664 → 8080 [SYN]
  p0->>p1: [16] 0.013 s HTTP POST /login HTTP/1.1  (application/x-www-form-urlen…
  p1-->>p0: [18] 0.018 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.018 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [22] 0.021 s HTTP POST /login HTTP/1.1  (application/x-www-form-urlen…
  p1-->>p0: [23] 0.023 s TCP HTTP/1.1 303 See Other
  p1-->>p0: [24] 0.023 s HTTP HTTP/1.1 303 See Other  (text/html)
  p0->>p1: [26] 2.143 s TCP 39674 → 8080 [SYN]
  p0->>p1: [29] 2.143 s HTTP GET /api/pop?botid=5564e65be1fd#amp;sysinfo=Linux#37;206.8…
  p1-->>p0: [31] 2.155 s HTTP HTTP/1.1 200 OK
  p0->>p1: [36] 3.158 s TCP 39690 → 8080 [SYN]
  p0->>p1: [39] 3.158 s HTTP GET /api/pop?botid=5564e65be1fd#amp;sysinfo=Linux#37;206.8…
  p1-->>p0: [41] 3.170 s HTTP HTTP/1.1 200 OK
  p0->>p1: [46] 4.030 s HTTP POST /api/push HTTP/1.1  (application/x-www-form-ur…
  p1-->>p0: [47] 4.035 s HTTP HTTP/1.1 200 OK
  p0->>p1: [49] 4.173 s TCP 39706 → 8080 [SYN]
  p0->>p1: [52] 4.173 s HTTP GET /api/pop?botid=5564e65be1fd#amp;sysinfo=Linux#37;206.8…
  p1-->>p0: [54] 4.187 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 4.188 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 4.196 s TCP 39708 → 8080 [SYN]
  p0->>p1: [64] 4.196 s HTTP POST /api/report HTTP/1.1  (application/x-www-form-…
  p1-->>p0: [66] 4.199 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 5.203 s TCP 39718 → 8080 [SYN]
  p0->>p1: [74] 5.203 s HTTP GET /api/pop?botid=5564e65be1fd#amp;sysinfo=Linux#37;206.8…
  p1-->>p0: [76] 5.216 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 6.219 s TCP 58182 → 8080 [SYN]
  Note over p0,p1: 273 more frame(s) not drawn, 202 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22"]
  y-axis "frames"
  bar [25, 0, 10, 10, 25, 10, 10, 25, 10, 10, 25, 10, 10, 25, 10, 10, 25, 10, 10, 10, 10, 10, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 237
  "HTTP" : 66
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:303 bytes:36836
  ip                                     frames:303 bytes:36836
    tcp                                  frames:303 bytes:36836
      http                               frames:66 bytes:19604
        data-text-lines                  frames:8 bytes:1899
          tcp.segments                   frames:8 bytes:1899
        urlencoded-form                  frames:10 bytes:4285
        mime_multipart                   frames:2 bytes:2997
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               122 13 kB         181 22 kB         303 36 kB         0.000000000        22.0876
```

Packets (first 40 of 303) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 39652 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760882490 TSecr=0 WS=128
    2   0.000028   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 39652 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077219129 TSecr=2760882490 WS=128
    3   0.000053   172.22.0.2 → 172.22.0.1   TCP 66 39652 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760882490 TSecr=4077219129
    4   0.000131   172.22.0.2 → 172.22.0.1   HTTP 213 GET /login HTTP/1.1 
    5   0.000142   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39652 [ACK] Seq=1 Ack=148 Win=65024 Len=0 TSval=4077219129 TSecr=2760882490
    6   0.006722   172.22.0.1 → 172.22.0.2   TCP 197 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.006765   172.22.0.2 → 172.22.0.1   TCP 66 39652 → 8080 [ACK] Seq=148 Ack=132 Win=64128 Len=0 TSval=2760882497 TSecr=4077219136
    8   0.006801   172.22.0.1 → 172.22.0.2   HTTP 1231 HTTP/1.1 200 OK  (text/html)
    9   0.006815   172.22.0.2 → 172.22.0.1   TCP 66 39652 → 8080 [ACK] Seq=148 Ack=1297 Win=67072 Len=0 TSval=2760882497 TSecr=4077219136
   10   0.007728   172.22.0.2 → 172.22.0.1   TCP 66 39652 → 8080 [FIN, ACK] Seq=148 Ack=1297 Win=67072 Len=0 TSval=2760882498 TSecr=4077219136
   11   0.007792   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39652 [FIN, ACK] Seq=1297 Ack=149 Win=65024 Len=0 TSval=4077219137 TSecr=2760882498
   12   0.007820   172.22.0.2 → 172.22.0.1   TCP 66 39652 → 8080 [ACK] Seq=149 Ack=1298 Win=67072 Len=0 TSval=2760882498 TSecr=4077219137
   13   0.012768   172.22.0.2 → 172.22.0.1   TCP 74 39664 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760882503 TSecr=0 WS=128
   14   0.012794   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 39664 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077219142 TSecr=2760882503 WS=128
   15   0.012817   172.22.0.2 → 172.22.0.1   TCP 66 39664 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760882503 TSecr=4077219142
   16   0.012871   172.22.0.2 → 172.22.0.1   HTTP 305 POST /login HTTP/1.1  (application/x-www-form-urlencoded)
   17   0.012881   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39664 [ACK] Seq=1 Ack=240 Win=65024 Len=0 TSval=4077219142 TSecr=2760882503
   18   0.018305   172.22.0.1 → 172.22.0.2   TCP 195 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.018353   172.22.0.2 → 172.22.0.1   TCP 66 39664 → 8080 [ACK] Seq=240 Ack=130 Win=64128 Len=0 TSval=2760882508 TSecr=4077219147
   20   0.018385   172.22.0.1 → 172.22.0.2   HTTP 140 HTTP/1.1 200 OK  (text/html)
   21   0.018399   172.22.0.2 → 172.22.0.1   TCP 66 39664 → 8080 [ACK] Seq=240 Ack=204 Win=64128 Len=0 TSval=2760882508 TSecr=4077219147
   22   0.020531   172.22.0.2 → 172.22.0.1   HTTP 305 POST /login HTTP/1.1  (application/x-www-form-urlencoded)
   23   0.023158   172.22.0.1 → 172.22.0.2   TCP 322 HTTP/1.1 303 See Other  [TCP segment of a reassembled PDU]
   24   0.023208   172.22.0.1 → 172.22.0.2   HTTP 150 HTTP/1.1 303 See Other  (text/html)
   25   0.024161   172.22.0.2 → 172.22.0.1   TCP 66 39664 → 8080 [ACK] Seq=479 Ack=544 Win=64128 Len=0 TSval=2760882514 TSecr=4077219152
   26   2.142970   172.22.0.2 → 172.22.0.1   TCP 74 39674 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760884633 TSecr=0 WS=128
   27   2.143025   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 39674 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077221272 TSecr=2760884633 WS=128
   28   2.143071   172.22.0.2 → 172.22.0.1   TCP 66 39674 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760884633 TSecr=4077221272
   29   2.143152   172.22.0.2 → 172.22.0.1   HTTP 268 GET /api/pop?botid=5564e65be1fd&sysinfo=Linux%206.8.0-149-generic HTTP/1.1 
   30   2.143172   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39674 [ACK] Seq=1 Ack=203 Win=65024 Len=0 TSval=4077221272 TSecr=2760884633
   31   2.154953   172.22.0.1 → 172.22.0.2   HTTP 194 HTTP/1.1 200 OK 
   32   2.154998   172.22.0.2 → 172.22.0.1   TCP 66 39674 → 8080 [ACK] Seq=203 Ack=129 Win=64128 Len=0 TSval=2760884645 TSecr=4077221284
   33   2.155758   172.22.0.2 → 172.22.0.1   TCP 66 39674 → 8080 [FIN, ACK] Seq=203 Ack=129 Win=64128 Len=0 TSval=2760884646 TSecr=4077221284
   34   2.155822   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39674 [FIN, ACK] Seq=129 Ack=204 Win=65024 Len=0 TSval=4077221285 TSecr=2760884646
   35   2.155850   172.22.0.2 → 172.22.0.1   TCP 66 39674 → 8080 [ACK] Seq=204 Ack=130 Win=64128 Len=0 TSval=2760884646 TSecr=4077221285
   36   3.158212   172.22.0.2 → 172.22.0.1   TCP 74 39690 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760885648 TSecr=0 WS=128
   37   3.158238   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 39690 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077222287 TSecr=2760885648 WS=128
   38   3.158259   172.22.0.2 → 172.22.0.1   TCP 66 39690 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760885648 TSecr=4077222287
   39   3.158300   172.22.0.2 → 172.22.0.1   HTTP 268 GET /api/pop?botid=5564e65be1fd&sysinfo=Linux%206.8.0-149-generic HTTP/1.1 
   40   3.158307   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 39690 [ACK] Seq=1 Ack=203 Win=65024 Len=0 TSval=4077222287 TSecr=2760885648
… 263 more
```

</details>

## Mechanism: Ares RAT command and control, 2016 version (CherryPy server)

**Who is who:** the attacker side is split: the lab `generator` runs the Ares agent (the compromised host) and an operator script; the `victim` service runs the Ares C2 server (attack) or a benign job-queue API (benign), both on port 8080. In this mission the generator is the infected client and the victim service is the C2 server. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as Agent + operator (generator)
  participant C as Ares C2 server (victim service)
  G->>C: operator logs in, queues commands
  loop every second
    G->>C: GET /api/pop?botid=..&sysinfo=..
    C-->>G: next command, Server: Ares
  end
  G->>C: POST /api/report botid, output
  G->>C: POST /api/upload, part uploaded (screenshot)
```

Ares 2016 (commit 65503b3840) is a Python RAT: the agent polls the C2 with GET /api/pop, runs the returned command, posts the output to /api/report and files (screenshots) to /api/upload; the CherryPy server names itself "Ares" in every reply (conf/server.conf). The lab runs the real server and agent; changes: the server listens on 0.0.0.0, the agent polls every 1 s, and the Windows-only screen grab returns a blank image.

### In this trace

```mermaid
sequenceDiagram
  participant G as Agent + operator
  participant C as C2 server
  loop 20 polls
    G->>C: GET /api/pop?botid=..
    C-->>G: command or empty, Server: Ares
  end
  G->>C: 3 reports, 2 uploads
```

Real capture. Rules 1091030, 1091031 and 1091033 fire.

### References

- [Ares at 65503b3840](https://github.com/sweetsoftware/Ares/tree/65503b38406ed2b85b030a5421b2aa2feb64afc1) — server/server.py, conf/server.conf, agent/python
- [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/) — Exploitation for Client Execution (dataset label)
- [MITRE ATT&CK T1071.001](https://attack.mitre.org/techniques/T1071/001/) — Web Protocols (the C2 channel)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.uri contains \"/api/pop?botid=\" && http.request.uri contains \"&sysinfo=\"", "min": 5, "claim": "agent beacons GET /api/pop?botid=..&sysinfo=.."},
  {"filter": "http.server == \"Ares\"", "min": 5, "claim": "every C2 reply carries Server: Ares"},
  {"filter": "http.request.method == \"POST\" && http.request.uri == \"/api/report\"", "min": 3, "claim": "command output posted to /api/report"},
  {"filter": "http.request.method == \"POST\" && http.request.uri == \"/api/upload\"", "min": 2, "claim": "two uploads (screenshot, file)"},
  {"filter": "mime_multipart.header.content-disposition contains \"uploaded\"", "min": 2, "claim": "multipart field \"uploaded\""},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 303 frames (1..20000)
- PASS 'http.request.uri contains "/api/pop?botid=" && http.request.uri contains "&sysinfo="' matches 20 frame(s), expected 5..∞ [claim: agent beacons GET /api/pop?botid=..&sysinfo=..]
- PASS 'http.server == "Ares"' matches 33 frame(s), expected 5..∞ [claim: every C2 reply carries Server: Ares]
- PASS 'http.request.method == "POST" && http.request.uri == "/api/report"' matches 3 frame(s), expected 3..∞ [claim: command output posted to /api/report]
- PASS 'http.request.method == "POST" && http.request.uri == "/api/upload"' matches 2 frame(s), expected 2..∞ [claim: two uploads (screenshot, file)]
- PASS 'mime_multipart.header.content-disposition contains "uploaded"' matches 2 frame(s), expected 2..∞ [claim: multipart field "uploaded"]
- PASS 'http' matches 66 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real implementation exists and its request framing (python-requests) matters for the http buffers
- **Server/client:** victim built from python:2.7-slim + CherryPy 8.9.1 + Ares 65503b3840 server (attack) or benign_api.py (benign); generator built from python:2.7-slim + requests 2.18.4 + Pillow 4.3.0 + Ares 65503b3840 agent
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/run.py` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-generator:latest` | `sha256:4cca47d1c924` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091030-ares-c2-victim:latest` | `sha256:d4398c4d04ef` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:2.7-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `9afa88ea7c61ca1f…` | same |
| [`gen/benign_client.py`](../gen/benign_client.py) | `f2a92ef29a2e6978…` | same |
| [`gen/run.py`](../gen/run.py) | `ea0c7c5ae80ee462…` | same |
| [`gen/run_agent.py`](../gen/run_agent.py) | `de3085d7c998f9da…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `9b4636b2a2931ad0…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `76d0d6ae41774a0d…` | same |
| [`victim-image/benign_api.py`](../victim-image/benign_api.py) | `a1b5657cd6547352…` | same |

Generator output (last 6 lines of [`attack.generator.log`](attack.generator.log)):

```text
('push', 'whoami', 200)
('push', 'uname -a', 200)
('push', 'screenshot', 200)
('push', 'upload /etc/hostname', 200)
('push', 'help', 200)
attack done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091030.ares_c2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
