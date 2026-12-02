# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:32:17Z; regenerate with: cyberlab doc <lab> benign.pcap -->

6 page loads of 31 requests over keep-alive connections, then one 300 KB upload in full-size segments; rules 277 and 278 stay silent.

| | |
|---|---|
| Mission | LOIC TCP flood against one server port, and normal browser page loads plus an upload to the same server, for MMT rules 277 and 278 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) |
| Lab | `277.loic_tcp_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:31:01Z |
| Frames | 745 (ether, pcap) |
| Duration | 4.931365 seconds (first packet 2026-12-02 20:30:47.168778 UTC) |
| Size | 451218 bytes |
| SHA-256 | `fad7cd5fb2290990e296f63d4354d7b64a2a3dd8a3511b4da8b5eb1a39857ddb` |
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
  n0 -- "418 frames" --> n1
  n1 -- "327 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.24.0.2` | `f6:1a:a1:f1:81:a9` | `generator` (`python:3.12-slim`) | 418 | 327 | Docker, while the lab ran |
| Server | `172.24.0.1` | `56:6c:b0:e9:53:cb` | `victim` (`nginx:1.27-alpine`) | 327 | 418 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood |
| Attack pattern (CAPEC) | [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) | HTTP DoS (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (a flood exploits nothing) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source, NewEraCracker/LOIC master src/XXPFlooder.cs and the frmMain.Designer.cs defaults (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread opens one connection and repeats send("U dun goofed"), sleep Delay+1 ms, reconnecting when the server closes. Departure: an emulator, not the WinForms binary; speed slider 5 instead of 0 so 1.5 s of flood stays under 1 MB

## What it contains

- **Protocol:** TCP 80 (raw text, not HTTP: LOIC writes its message into the socket)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 277 and 278, probe_attrs.sh on tcp.p_payload tcp.payload_len
- **Mission scope:** LOIC TCP flooding (XXPFlooder, TCP mode) against an nginx victim on port 80, for mmt-security flood rules (issue #91, T1498.001 TCP)
- **Requested:** 2026-12-02: issue #91 T1498.001 TCP flood rules 277/278 need LOIC TCP traces → attack.pcap, benign.pcap

### Exchange

30 of 745 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.24.0.2
  participant p1 as Server<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 58162 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.003 s TCP 58166 → 80 [SYN]
  p0->>p1: [14] 0.003 s TCP 58168 → 80 [SYN]
  p0->>p1: [17] 0.003 s TCP 58170 → 80 [SYN]
  p0->>p1: [19] 0.003 s HTTP GET /static/asset00.js HTTP/1.1
  p0->>p1: [22] 0.003 s HTTP GET /static/asset02.js HTTP/1.1
  p0->>p1: [24] 0.003 s HTTP GET /static/asset01.js HTTP/1.1
  p1-->>p0: [26] 0.003 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [28] 0.003 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [30] 0.003 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [32] 0.004 s HTTP GET /static/asset07.js HTTP/1.1
  p1-->>p0: [33] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [34] 0.004 s HTTP GET /static/asset06.js HTTP/1.1
  p1-->>p0: [35] 0.004 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [36] 0.004 s TCP 58182 → 80 [SYN]
  p0->>p1: [39] 0.004 s HTTP GET /static/asset12.js HTTP/1.1
  p0->>p1: [40] 0.004 s HTTP GET /static/asset03.js HTTP/1.1
  p1-->>p0: [42] 0.005 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [43] 0.005 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [45] 0.006 s HTTP GET /static/asset08.js HTTP/1.1
  p0->>p1: [46] 0.006 s HTTP GET /static/asset13.js HTTP/1.1
  p1-->>p0: [47] 0.006 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p1-->>p0: [48] 0.006 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [49] 0.006 s HTTP GET /static/asset19.js HTTP/1.1
  p1-->>p0: [50] 0.006 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [51] 0.008 s HTTP GET /static/asset09.js HTTP/1.1
  p1-->>p0: [52] 0.008 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [53] 0.008 s HTTP GET /static/asset18.js HTTP/1.1
  Note over p0,p1: 715 more frame(s) not drawn, 310 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8"]
  y-axis "frames"
  bar [118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 118, 0, 0, 0, 37]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 374
  "TCP" : 371
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:745 bytes:439274
  ip                                     frames:745 bytes:439274
    tcp                                  frames:745 bytes:439274
      http                               frames:374 bytes:118832
        data-text-lines                  frames:6 bytes:1290
        media                            frames:180 bytes:41040
        data                             frames:2 bytes:12560
          tcp.segments                   frames:1 bytes:12330
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1               327 52 kB         418 387 kB        745 439 kB        0.000000000         4.9314
```

Packets (first 40 of 745) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 74 58162 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194885765 TSecr=0 WS=128
    2   0.000031   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58162 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135472221 TSecr=3194885765 WS=128
    3   0.000054   172.24.0.2 → 172.24.0.1   TCP 66 58162 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194885765 TSecr=135472221
    4   0.000145   172.24.0.2 → 172.24.0.1   HTTP 337 GET /index.html HTTP/1.1 
    5   0.000152   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58162 [ACK] Seq=1 Ack=272 Win=64896 Len=0 TSval=135472221 TSecr=3194885765
    6   0.000496   172.24.0.1 → 172.24.0.2   HTTP 215 HTTP/1.1 200 OK  (text/html)
    7   0.000521   172.24.0.2 → 172.24.0.1   TCP 66 58162 → 80 [ACK] Seq=272 Ack=150 Win=64128 Len=0 TSval=3194885765 TSecr=135472221
    8   0.000914   172.24.0.2 → 172.24.0.1   TCP 66 58162 → 80 [FIN, ACK] Seq=272 Ack=150 Win=64128 Len=0 TSval=3194885766 TSecr=135472221
    9   0.001021   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58162 [FIN, ACK] Seq=150 Ack=273 Win=64896 Len=0 TSval=135472222 TSecr=3194885766
   10   0.001044   172.24.0.2 → 172.24.0.1   TCP 66 58162 → 80 [ACK] Seq=273 Ack=151 Win=64128 Len=0 TSval=3194885766 TSecr=135472222
   11   0.002578   172.24.0.2 → 172.24.0.1   TCP 74 58166 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194885767 TSecr=0 WS=128
   12   0.002607   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58166 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135472223 TSecr=3194885767 WS=128
   13   0.002628   172.24.0.2 → 172.24.0.1   TCP 66 58166 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194885767 TSecr=135472223
   14   0.002754   172.24.0.2 → 172.24.0.1   TCP 74 58168 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194885768 TSecr=0 WS=128
   15   0.002790   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58168 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135472224 TSecr=3194885768 WS=128
   16   0.002817   172.24.0.2 → 172.24.0.1   TCP 66 58168 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194885768 TSecr=135472224
   17   0.002830   172.24.0.2 → 172.24.0.1   TCP 74 58170 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194885768 TSecr=0 WS=128
   18   0.002848   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58170 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135472224 TSecr=3194885768 WS=128
   19   0.002849   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset00.js HTTP/1.1 
   20   0.002863   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58166 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=135472224 TSecr=3194885768
   21   0.002868   172.24.0.2 → 172.24.0.1   TCP 66 58170 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194885768 TSecr=135472224
   22   0.002892   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset02.js HTTP/1.1 
   23   0.002902   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58168 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=135472224 TSecr=3194885768
   24   0.002920   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset01.js HTTP/1.1 
   25   0.002927   172.24.0.1 → 172.24.0.2   TCP 66 80 → 58170 [ACK] Seq=1 Ack=279 Win=64896 Len=0 TSval=135472224 TSecr=3194885768
   26   0.002966   172.24.0.1 → 172.24.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   27   0.002976   172.24.0.2 → 172.24.0.1   TCP 66 58166 → 80 [ACK] Seq=279 Ack=163 Win=64128 Len=0 TSval=3194885768 TSecr=135472224
   28   0.003080   172.24.0.1 → 172.24.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   29   0.003097   172.24.0.2 → 172.24.0.1   TCP 66 58168 → 80 [ACK] Seq=279 Ack=163 Win=64128 Len=0 TSval=3194885768 TSecr=135472224
   30   0.003254   172.24.0.1 → 172.24.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   31   0.003282   172.24.0.2 → 172.24.0.1   TCP 66 58170 → 80 [ACK] Seq=279 Ack=163 Win=64128 Len=0 TSval=3194885768 TSecr=135472224
   32   0.003634   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset07.js HTTP/1.1 
   33   0.003735   172.24.0.1 → 172.24.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   34   0.003950   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset06.js HTTP/1.1 
   35   0.004014   172.24.0.1 → 172.24.0.2   HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   36   0.004092   172.24.0.2 → 172.24.0.1   TCP 74 58182 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3194885769 TSecr=0 WS=128
   37   0.004113   172.24.0.1 → 172.24.0.2   TCP 74 80 → 58182 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=135472225 TSecr=3194885769 WS=128
   38   0.004130   172.24.0.2 → 172.24.0.1   TCP 66 58182 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3194885769 TSecr=135472225
   39   0.004356   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset12.js HTTP/1.1 
   40   0.004488   172.24.0.2 → 172.24.0.1   HTTP 344 GET /static/asset03.js HTTP/1.1
… 705 more
```

</details>

## Mechanism: LOIC TCP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, one connection each
    A->>V: SYN, handshake
    loop until the server closes, for 1.5 s
      A->>V: "U dun goofed", one small segment
      Note over A: sleep Delay+1 ms
    end
    Note over A,V: nginx would answer 400 and close after its header buffer fills, and the thread would reconnect, but 1.5 s of junk (about 2.8 KB per connection) stays under that, so this trace holds 10 connections
  end
```

LOIC's TCP mode opens one connection per thread and writes the message box text (default "U dun goofed", optionally with 6 random capital letters) into it in a tight loop with Nagle off, so every write is one small segment; when the server closes, the thread opens a new connection. What a detector keys on: a stream of tiny client segments on one connection with almost no data coming back (rule 277: 200 segments of at most 128 bytes per second per client, server and port, with replies under 1 in 20), and the default message itself (rule 278). The lab emulates the C# loop in Python; the speed slider is set to 5 so 1.5 s of traffic fits under 1 MB.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator, browser-like)
  participant S as Server (nginx)
  loop 6 page loads, 0.8 s apart
    C->>S: GET page, then 30 assets over 6 keep-alive connections
  end
  C->>S: POST 300 KB upload in large segments
```

Expected verdicts: rules 277 and 278 stay silent. Page loads send requests of a few hundred bytes and get as much back; the upload uses large segments. Real capture.

### References

- [LOIC XXPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs) — the per-thread TCP/UDP loop
- [LOIC frmMain.Designer.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs) — defaults: message "U dun goofed", 10 threads
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 150},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.payload contains \"U dun goofed\"", "max": 0, "claim": "no LOIC message"},
  {"filter": "tcp.len > 1000 && tcp.dstport == 80", "min": 10, "claim": "the upload in large segments (the capture sees the sender's offloaded segments, up to 64 KB)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 745 frames (1..20000)
- PASS 'http.request' matches 187 frame(s), expected 150..∞
- PASS 'http' matches 374 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.payload contains "U dun goofed"' matches 0 frame(s), expected 0..0 [claim: no LOIC message]
- PASS 'tcp.len > 1000 && tcp.dstport == 80' matches 18 frame(s), expected 10..∞ [claim: the upload in large segments (the capture sees the sender's offloaded segments, up to 64 KB)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rule 277 counts segments per second, so it needs a real TCP stack (segmenting, Nagle off, ACK pacing) and a real server that closes the connection
- **Server/client:** nginx:1.27-alpine victim; python:3.12-slim generator running loic_emu.py (stdlib)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `sh /lab/gen.sh` |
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
| [`benign_web.py`](../benign_web.py) | `bb1a3cabcf9e48fe…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `8bcb6021a300e17e…` | same |
| [`gen.sh`](../gen.sh) | `939bec65d719df96…` | same |
| [`loic_emu.py`](../loic_emu.py) | `1ad71d2825a5044f…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |

Generator output (last 7 lines of [`benign.generator.log`](benign.generator.log)):

```text
page load 1 ok (31 requests)
page load 2 ok (31 requests)
page load 3 ok (31 requests)
page load 4 ok (31 requests)
page load 5 ok (31 requests)
page load 6 ok (31 requests)
upload 200 300 KB
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`277.loic_tcp_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
