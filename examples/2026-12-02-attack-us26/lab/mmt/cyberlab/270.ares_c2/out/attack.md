# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:43:01Z; regenerate with: cyberlab doc <lab> attack.pcap -->

12 s of an agent: hellos every 1 s (0.5 s while active), "screenshot" queued on the 4th hello (report + multipart upload of a .png), "uname -a" on the 7th (canned report); rule 270: POST /api/<user>_<8+ digits>/(hello|report|upload), fires on each; rule 271: response header Server: Ares, fires on each.

| | |
|---|---|
| Mission | Ares botnet agent-to-C2 HTTP traffic (hellos, command output, screenshot upload), and a normal REST client on the same port, for MMT rules 270 and 271 |
| Standards | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1113](https://attack.mitre.org/techniques/T1113/), [T1041](https://attack.mitre.org/techniques/T1041/), [T1203](https://attack.mitre.org/techniques/T1203/) |
| Lab | `270.ares_c2` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:42:59Z |
| Frames | 304 (ether, pcap) |
| Duration | 11.104975 seconds (first packet 2026-12-02 20:42:30.821895 UTC) |
| Size | 36479 bytes |
| SHA-256 | `ddac9640548ba3e2e3a66029809e63a28032f36f61fb1a5020d3efba3d588042` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `python:3.12-slim`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>python:3.12-slim"]
  end
  n0 -- "152 frames" --> n1
  n1 -- "152 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `26:61:8e:7d:63:16` | `generator` (built from `generator-image/`) | 152 | 152 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `ba:3e:99:19:22:0f` | `victim` (`python:3.12-slim`) | 152 | 152 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols |
| ATT&CK technique | [T1113](https://attack.mitre.org/techniques/T1113/) | Screen Capture |
| ATT&CK technique | [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel |
| ATT&CK technique | [T1203](https://attack.mitre.org/techniques/T1203/) | Exploitation for Client Execution (the dataset's label) (attack.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Ares source (https://github.com/sweetsoftware/Ares: agent/agent.py run loop, server_hello, send_output, upload, screenshot; server/api/__init__.py routes; server/ares.py Server header; requirements.txt requests 2.18.4, Werkzeug 0.12.2) → the server emulates the three agent routes and the header, the agent emulates the request sequence on python-requests 2.18.4. Departure: emulators (the real server needs an admin session to queue commands; the real agent executes commands and takes real screenshots, which safety.md forbids)

## What it contains

- **Protocol:** HTTP/1.0 responses and HTTP/1.1 requests over TCP 8080 (Ares README: runserver -p 8080)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 270 (agent requests) and 271 (C2 responses), probe_attrs.sh on tcp.p_payload http.uri http.server
- **Mission scope:** Ares (sweetsoftware/Ares, Dec 2017) agent/C2 HTTP exchange on TCP 8080, for mmt-security C2 rules (issue #91, T1203 labelled, C2 over web protocols)
- **Requested:** 2026-12-02: issue #91 T1203 Ares C2 rules 270/271 need agent/C2 traces → attack.pcap, benign.pcap

### Exchange

30 of 304 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 58320 → 8080 [SYN]
  p0->>p1: [4] 0.001 s TCP POST /api/root_42200444265238/hello HTTP/1.1
  p0->>p1: [6] 0.001 s HTTP/JSON POST /api/root_42200444265238/hello HTTP/1.1 , …
  p1-->>p0: [8] 0.002 s HTTP HTTP/1.0 200 OK
  p0->>p1: [13] 1.006 s TCP 58326 → 8080 [SYN]
  p0->>p1: [16] 1.007 s TCP POST /api/root_42200444265238/hello HTTP/1.1
  p0->>p1: [18] 1.007 s HTTP/JSON POST /api/root_42200444265238/hello HTTP/1.1 ,…
  p1-->>p0: [20] 1.007 s HTTP HTTP/1.0 200 OK
  p0->>p1: [25] 2.012 s TCP 58328 → 8080 [SYN]
  p0->>p1: [28] 2.012 s TCP POST /api/root_42200444265238/hello HTTP/1.1
  p0->>p1: [30] 2.012 s HTTP/JSON POST /api/root_42200444265238/hello HTTP/1.1 ,…
  p1-->>p0: [32] 2.014 s HTTP HTTP/1.0 200 OK
  p0->>p1: [37] 3.018 s TCP 35192 → 8080 [SYN]
  p0->>p1: [40] 3.018 s TCP POST /api/root_42200444265238/hello HTTP/1.1
  p0->>p1: [42] 3.018 s HTTP/JSON POST /api/root_42200444265238/hello HTTP/1.1 ,…
  p1-->>p0: [44] 3.019 s TCP HTTP/1.0 200 OK
  p1-->>p0: [46] 3.019 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [51] 3.022 s TCP 35200 → 8080 [SYN]
  p0->>p1: [54] 3.023 s TCP POST /api/root_42200444265238/report HTTP/1.1
  p0->>p1: [56] 3.023 s HTTP POST /api/root_42200444265238/report HTTP/1.1  (app…
  p1-->>p0: [58] 3.023 s HTTP HTTP/1.0 200 OK
  p0->>p1: [63] 3.028 s TCP 35202 → 8080 [SYN]
  p0->>p1: [66] 3.028 s TCP POST /api/root_42200444265238/report HTTP/1.1
  p0->>p1: [68] 3.028 s HTTP POST /api/root_42200444265238/report HTTP/1.1  (app…
  p1-->>p0: [70] 3.029 s HTTP HTTP/1.0 200 OK
  p0->>p1: [75] 3.032 s TCP 35212 → 8080 [SYN]
  p0->>p1: [78] 3.032 s TCP POST /api/root_42200444265238/upload HTTP/1.1
  p0->>p1: [80] 3.032 s HTTP POST /api/root_42200444265238/upload HTTP/1.1
  p1-->>p0: [82] 3.033 s HTTP HTTP/1.0 200 OK
  p0->>p1: [87] 3.037 s TCP 35220 → 8080 [SYN]
  Note over p0,p1: 274 more frame(s) not drawn, 202 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5", "10", "10.5", "11"]
  y-axis "frames"
  bar [12, 0, 12, 0, 12, 0, 62, 12, 50, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 0, 12, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 254
  "HTTP" : 30
  "HTTP/JSON" : 20
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:304 bytes:31591
  ip                                     frames:304 bytes:31591
    tcp                                  frames:304 bytes:31591
      http                               frames:50 bytes:8448
        json                             frames:20 bytes:3060
          tcp.segments                   frames:20 bytes:3060
        data-text-lines                  frames:2 bytes:150
          tcp.segments                   frames:2 bytes:150
        urlencoded-form                  frames:4 bytes:463
          tcp.segments                   frames:4 bytes:463
        mime_multipart                   frames:1 bytes:290
          tcp.segments                   frames:1 bytes:290
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               152 13 kB         152 18 kB         304 31 kB         0.000000000        11.1050
```

Packets (first 40 of 304) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 58320 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761196220 TSecr=0 WS=128
    2   0.000027   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 58320 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077532859 TSecr=2761196220 WS=128
    3   0.000052   172.22.0.2 → 172.22.0.1   TCP 66 58320 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761196220 TSecr=4077532859
    4   0.000621   172.22.0.2 → 172.22.0.1   TCP 290 POST /api/root_42200444265238/hello HTTP/1.1  [TCP segment of a reassembled PDU]
    5   0.000639   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58320 [ACK] Seq=1 Ack=225 Win=65024 Len=0 TSval=4077532860 TSecr=2761196221
    6   0.000677   172.22.0.2 → 172.22.0.1   HTTP/JSON 153 POST /api/root_42200444265238/hello HTTP/1.1 , JSON (application/json)
    7   0.000684   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58320 [ACK] Seq=1 Ack=312 Win=65024 Len=0 TSval=4077532860 TSecr=2761196221
    8   0.001775   172.22.0.1 → 172.22.0.2   HTTP 195 HTTP/1.0 200 OK 
    9   0.001810   172.22.0.2 → 172.22.0.1   TCP 66 58320 → 8080 [ACK] Seq=312 Ack=130 Win=64128 Len=0 TSval=2761196222 TSecr=4077532861
   10   0.001874   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58320 [FIN, ACK] Seq=130 Ack=312 Win=65024 Len=0 TSval=4077532861 TSecr=2761196222
   11   0.002722   172.22.0.2 → 172.22.0.1   TCP 66 58320 → 8080 [FIN, ACK] Seq=312 Ack=131 Win=64128 Len=0 TSval=2761196223 TSecr=4077532861
   12   0.002748   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58320 [ACK] Seq=131 Ack=313 Win=65024 Len=0 TSval=4077532862 TSecr=2761196223
   13   1.006385   172.22.0.2 → 172.22.0.1   TCP 74 58326 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761197226 TSecr=0 WS=128
   14   1.006420   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 58326 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077533865 TSecr=2761197226 WS=128
   15   1.006450   172.22.0.2 → 172.22.0.1   TCP 66 58326 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761197226 TSecr=4077533865
   16   1.006509   172.22.0.2 → 172.22.0.1   TCP 290 POST /api/root_42200444265238/hello HTTP/1.1  [TCP segment of a reassembled PDU]
   17   1.006519   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58326 [ACK] Seq=1 Ack=225 Win=65024 Len=0 TSval=4077533865 TSecr=2761197226
   18   1.006565   172.22.0.2 → 172.22.0.1   HTTP/JSON 153 POST /api/root_42200444265238/hello HTTP/1.1 , JSON (application/json)
   19   1.006573   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58326 [ACK] Seq=1 Ack=312 Win=65024 Len=0 TSval=4077533866 TSecr=2761197227
   20   1.007273   172.22.0.1 → 172.22.0.2   HTTP 195 HTTP/1.0 200 OK 
   21   1.007313   172.22.0.2 → 172.22.0.1   TCP 66 58326 → 8080 [ACK] Seq=312 Ack=130 Win=64128 Len=0 TSval=2761197227 TSecr=4077533866
   22   1.007380   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58326 [FIN, ACK] Seq=130 Ack=312 Win=65024 Len=0 TSval=4077533866 TSecr=2761197227
   23   1.008051   172.22.0.2 → 172.22.0.1   TCP 66 58326 → 8080 [FIN, ACK] Seq=312 Ack=131 Win=64128 Len=0 TSval=2761197228 TSecr=4077533866
   24   1.008078   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58326 [ACK] Seq=131 Ack=313 Win=65024 Len=0 TSval=4077533867 TSecr=2761197228
   25   2.011589   172.22.0.2 → 172.22.0.1   TCP 74 58328 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761198232 TSecr=0 WS=128
   26   2.011628   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 58328 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077534871 TSecr=2761198232 WS=128
   27   2.011665   172.22.0.2 → 172.22.0.1   TCP 66 58328 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761198232 TSecr=4077534871
   28   2.011733   172.22.0.2 → 172.22.0.1   TCP 290 POST /api/root_42200444265238/hello HTTP/1.1  [TCP segment of a reassembled PDU]
   29   2.011745   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58328 [ACK] Seq=1 Ack=225 Win=65024 Len=0 TSval=4077534871 TSecr=2761198232
   30   2.011788   172.22.0.2 → 172.22.0.1   HTTP/JSON 153 POST /api/root_42200444265238/hello HTTP/1.1 , JSON (application/json)
   31   2.011797   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58328 [ACK] Seq=1 Ack=312 Win=65024 Len=0 TSval=4077534871 TSecr=2761198232
   32   2.013996   172.22.0.1 → 172.22.0.2   HTTP 195 HTTP/1.0 200 OK 
   33   2.014045   172.22.0.2 → 172.22.0.1   TCP 66 58328 → 8080 [ACK] Seq=312 Ack=130 Win=64128 Len=0 TSval=2761198234 TSecr=4077534873
   34   2.014119   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58328 [FIN, ACK] Seq=130 Ack=312 Win=65024 Len=0 TSval=4077534873 TSecr=2761198234
   35   2.014982   172.22.0.2 → 172.22.0.1   TCP 66 58328 → 8080 [FIN, ACK] Seq=312 Ack=131 Win=64128 Len=0 TSval=2761198235 TSecr=4077534873
   36   2.015010   172.22.0.1 → 172.22.0.2   TCP 66 8080 → 58328 [ACK] Seq=131 Ack=313 Win=65024 Len=0 TSval=4077534874 TSecr=2761198235
   37   3.017994   172.22.0.2 → 172.22.0.1   TCP 74 35192 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2761199238 TSecr=0 WS=128
   38   3.018034   172.22.0.1 → 172.22.0.2   TCP 74 8080 → 35192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077535877 TSecr=2761199238 WS=128
   39   3.018067   172.22.0.2 → 172.22.0.1   TCP 66 35192 → 8080 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2761199238 TSecr=4077535877
   40   3.018130   172.22.0.2 → 172.22.0.1   TCP 290 POST /api/root_42200444265238/hello HTTP/1.1  [TCP segment of a reassembled PDU]
… 264 more
```

</details>

## Mechanism: Ares botnet command and control over HTTP (T1071.001; the dataset labels the capture T1203)

**Who is who:** the attacker's C2 server is the lab's `victim` service (ares_server.py on TCP 8080, emulating the Ares server routes); the infected host is the `generator` service (ares_agent.py on python-requests 2.18.4, emulating the Ares agent). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant B as Bot (generator, Ares agent emulator)
  participant C as C2 (victim, Ares server emulator)
  loop every 1 s when idle, 0.5 s when active
    B->>C: POST /api/user_node/hello with platform, hostname, username
    C->>B: 200, Server Ares, body = next command or empty
  end
  B->>C: POST /api/user_node/report with the command echo
  B->>C: POST /api/user_node/upload, multipart field uploaded, a png
  C->>B: 200, Server Ares
```

The Ares agent polls its server with an HTTP POST to /api/<uid>/hello, where uid is the user name, an underscore and uuid.getnode() (the MAC address as a decimal number, 8 to 15 digits). The reply body is the next command; the agent echoes it and its output to /report and sends files and screenshots to /upload. Every server response carries the header Server: Ares. What a detector keys on: the agent path shape (rule 270) and the server header (rule 271). This lab emulates both ends from the source with the same HTTP library version; no command runs and the screenshot is a generated 1x1 PNG.

### In this trace

```mermaid
sequenceDiagram
  participant B as Bot (generator)
  participant C as C2 (victim)
  loop 12 s of hellos
    B->>C: POST hello
    C->>B: empty, or screenshot on the 4th, or uname on the 7th
  end
  B->>C: report and upload after screenshot
  B->>C: two reports after uname
```

Expected verdicts: rule 270 fires on every agent request, rule 271 on every C2 response. Real capture of the emulators.

### References

- [Ares agent.py](https://github.com/sweetsoftware/Ares/blob/master/agent/agent.py) — uid, hello, report, upload, screenshot
- [Ares server API](https://github.com/sweetsoftware/Ares/blob/master/server/api/__init__.py) — the agent routes
- [Ares server ares.py](https://github.com/sweetsoftware/Ares/blob/master/server/ares.py) — the Server: Ares header
- [MITRE ATT&CK T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) — C2 over HTTP
- [MITRE ATT&CK T1113 Screen Capture](https://attack.mitre.org/techniques/T1113/) — the screenshot command
- [MITRE ATT&CK T1041 Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) — uploads over the C2 channel
- [MITRE ATT&CK T1203 Exploitation for Client Execution](https://attack.mitre.org/techniques/T1203/) — the dataset's label for this capture

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\" && http.request.uri matches \"^/api/[^/]+_[0-9]+/hello$\"", "min": 8, "claim": "agent hellos to /api/<user>_<node>/hello"},
  {"filter": "http.request.uri matches \"/report$\"", "min": 3, "claim": "command output reports"},
  {"filter": "http.request.uri matches \"/upload$\" && mime_multipart.header.content-disposition contains \"uploaded\"", "min": 1, "claim": "screenshot upload in multipart field uploaded"},
  {"filter": "http.server == \"Ares\"", "min": 8, "claim": "every C2 response says Server: Ares"},
  {"filter": "http.user_agent contains \"python-requests/2.18.4\"", "min": 8, "claim": "python-requests 2.18.4 user agent"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 304 frames (1..10000)
- PASS 'http.request.method == "POST" && http.request.uri matches "^/api/[^/]+_[0-9]+/hello$"' matches 20 frame(s), expected 8..∞ [claim: agent hellos to /api/<user>_<node>/hello]
- PASS 'http.request.uri matches "/report$"' matches 4 frame(s), expected 3..∞ [claim: command output reports]
- PASS 'http.request.uri matches "/upload$" && mime_multipart.header.content-disposition contains "uploaded"' matches 1 frame(s), expected 1..∞ [claim: screenshot upload in multipart field uploaded]
- PASS 'http.server == "Ares"' matches 25 frame(s), expected 8..∞ [claim: every C2 response says Server: Ares]
- PASS 'http.user_agent contains "python-requests/2.18.4"' matches 25 frame(s), expected 8..∞ [claim: python-requests 2.18.4 user agent]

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

- **Generator:** lab — real python-requests framing and a real HTTP server; the request sequence follows the agent source
- **Server/client:** python:3.12-slim victim running ares_server.py (stdlib); python:3.6-slim + requests 2.18.4 generator running ares_agent.py / rest_client.py
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 8080` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh -c sleep 3; if [ "$$MODE" = attack ]; then python /lab/ares_agent.py http://victim:8080 12; else python /lab/rest_client.py http://victim:8080; fi` |
| victim | `python:3.12-slim` | `python /lab/ares_server.py 8080` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `cyberlab-270-ares-c2-generator:latest` | `sha256:be04ac132751` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.6-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`ares_agent.py`](../ares_agent.py) | `eb6dd22ccc11252d…` | same |
| [`ares_server.py`](../ares_server.py) | `cd9bff0fbb398a12…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a30cdbea25ebdf1a…` | same |
| [`rest_client.py`](../rest_client.py) | `25f1fa468cd1428e…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `7000ccbdceeeed29…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
ares agent emulation done, uid root_42200444265238
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`270.ares_c2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
