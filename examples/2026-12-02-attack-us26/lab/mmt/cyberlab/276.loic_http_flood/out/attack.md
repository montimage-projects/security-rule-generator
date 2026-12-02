# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:32:11Z; regenerate with: cyberlab doc <lab> attack.pcap -->

10 emulated LOIC threads, about 450 GETs per second for 1.5 s, one TCP connection per GET; rule 276: 100 requests from one source to one server port within 1 s, fires.

| | |
|---|---|
| Mission | LOIC HTTP flood against one web server, and normal browser page loads plus an upload to the same server, for MMT rule 276 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) |
| Lab | `276.loic_http_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:29:34Z |
| Frames | 5214 (ether, pcap) |
| Duration | 1.453817 second (first packet 2026-12-02 20:29:23.684362 UTC) |
| Size | 621711 bytes |
| SHA-256 | `42171bcc4e4a9aa1e9d4a100f8ae2147072ad55317c1b2dcdcf76f65431e26e2` |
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
  n0 -- "3257 frames" --> n1
  n1 -- "1957 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `2e:09:9f:d2:4a:ce` | `generator` (`python:3.12-slim`) | 3257 | 1957 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `12:dc:69:c7:44:09` | `victim` (`nginx:1.27-alpine`) | 1957 | 3257 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

**Method followed:** LOIC source, NewEraCracker/LOIC master src/HTTPFlooder.cs and src/Functions.cs RandomHttpHeader (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread repeats the C# loop: new connection, one GET with LOIC's exact header set and random Firefox 36-46 user agent, close, sleep Delay+1 ms. Departure: an emulator, not the WinForms binary; speed slider 20 instead of 0 so 1.5 s of flood stays under 1 MB

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rule 276, probe_attrs.sh on tcp.p_payload
- **Mission scope:** LOIC HTTP flooding (HTTPFlooder) against an nginx victim, for an mmt-security flood rule (issue #91, T1498.001 HTTP)
- **Requested:** 2026-12-02: issue #91 T1498.001 HTTP flood rule 276 needs LOIC HTTP traces → attack.pcap, benign.pcap

### Exchange

30 of 5214 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 51234 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 51236 → 80 [SYN]
  p0->>p1: [6] 0.000 s TCP 51242 → 80 [SYN]
  p0->>p1: [10] 0.001 s TCP 51244 → 80 [SYN]
  p0->>p1: [13] 0.001 s HTTP GET / HTTP/1.1
  p0->>p1: [15] 0.001 s HTTP GET / HTTP/1.1
  p0->>p1: [17] 0.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.001 s HTTP HTTP/1.1 200 OK
  p1-->>p0: [23] 0.001 s HTTP HTTP/1.1 200 OK
  p0->>p1: [24] 0.001 s TCP 51242 → 80 [RST]
  p1-->>p0: [25] 0.001 s HTTP HTTP/1.1 200 OK
  p0->>p1: [26] 0.001 s TCP 51234 → 80 [RST]
  p0->>p1: [27] 0.001 s TCP 51260 → 80 [SYN]
  p0->>p1: [30] 0.002 s HTTP GET / HTTP/1.1
  p1-->>p0: [32] 0.002 s HTTP HTTP/1.1 200 OK
  p0->>p1: [34] 0.002 s HTTP GET / HTTP/1.1
  p0->>p1: [36] 0.002 s TCP 51244 → 80 [RST, ACK]
  p0->>p1: [37] 0.002 s TCP 51274 → 80 [SYN]
  p1-->>p0: [40] 0.003 s HTTP HTTP/1.1 200 OK
  p0->>p1: [42] 0.003 s TCP 51260 → 80 [RST, ACK]
  p0->>p1: [43] 0.003 s HTTP GET / HTTP/1.1
  p1-->>p0: [46] 0.003 s HTTP HTTP/1.1 200 OK
  p0->>p1: [47] 0.003 s TCP 51274 → 80 [RST]
  p0->>p1: [48] 0.003 s TCP 51288 → 80 [SYN]
  p0->>p1: [51] 0.004 s TCP 51304 → 80 [SYN]
  p0->>p1: [54] 0.004 s HTTP GET / HTTP/1.1
  p1-->>p0: [56] 0.004 s HTTP HTTP/1.1 200 OK
  p0->>p1: [58] 0.004 s HTTP GET / HTTP/1.1
  p1-->>p0: [60] 0.004 s HTTP HTTP/1.1 200 OK
  p0->>p1: [62] 0.004 s TCP 51288 → 80 [RST, ACK]
  Note over p0,p1: 5184 more frame(s) not drawn, 2607 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3", "1.35", "1.4", "1.45"]
  y-axis "frames"
  bar [200, 200, 160, 162, 176, 208, 176, 160, 160, 160, 162, 213, 181, 168, 160, 228, 176, 160, 160, 215, 185, 160, 160, 184, 211, 167, 160, 178, 200, 24]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3914
  "HTTP" : 1300
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:5214 bytes:538263
  ip                                     frames:5214 bytes:538263
    tcp                                  frames:5214 bytes:538263
      http                               frames:1300 bytes:275347
        data                             frames:650 bytes:149500
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1957 240 kB       3257 297 kB       5214 538 kB        0.000000000         1.4538
```

Packets (first 40 of 5214) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 51234 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409082 TSecr=0 WS=128
    2   0.000038   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51234 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745721 TSecr=2760409082 WS=128
    3   0.000042   172.22.0.2 → 172.22.0.1   TCP 74 51236 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409082 TSecr=0 WS=128
    4   0.000060   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51236 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745721 TSecr=2760409082 WS=128
    5   0.000093   172.22.0.2 → 172.22.0.1   TCP 66 51236 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745721
    6   0.000110   172.22.0.2 → 172.22.0.1   TCP 74 51242 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409083 TSecr=0 WS=128
    7   0.000132   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51242 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745722 TSecr=2760409083 WS=128
    8   0.000134   172.22.0.2 → 172.22.0.1   TCP 66 51234 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745721
    9   0.000157   172.22.0.2 → 172.22.0.1   TCP 66 51242 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745722
   10   0.000571   172.22.0.2 → 172.22.0.1   TCP 74 51244 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409083 TSecr=0 WS=128
   11   0.000596   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51244 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745722 TSecr=2760409083 WS=128
   12   0.000621   172.22.0.2 → 172.22.0.1   TCP 66 51244 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745722
   13   0.000808   172.22.0.2 → 172.22.0.1   HTTP 190 GET / HTTP/1.1 
   14   0.000832   172.22.0.1 → 172.22.0.2   TCP 66 80 → 51236 [ACK] Seq=1 Ack=125 Win=65152 Len=0 TSval=4076745722 TSecr=2760409083
   15   0.000910   172.22.0.2 → 172.22.0.1   HTTP 197 GET / HTTP/1.1 
   16   0.000926   172.22.0.1 → 172.22.0.2   TCP 66 80 → 51234 [ACK] Seq=1 Ack=132 Win=65152 Len=0 TSval=4076745722 TSecr=2760409083
   17   0.000945   172.22.0.2 → 172.22.0.1   HTTP 191 GET / HTTP/1.1 
   18   0.000950   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   19   0.000955   172.22.0.1 → 172.22.0.2   TCP 66 80 → 51242 [ACK] Seq=1 Ack=126 Win=65152 Len=0 TSval=4076745722 TSecr=2760409083
   20   0.000969   172.22.0.2 → 172.22.0.1   TCP 66 51234 → 80 [FIN, ACK] Seq=132 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745722
   21   0.000982   172.22.0.2 → 172.22.0.1   TCP 66 51236 → 80 [ACK] Seq=125 Ack=165 Win=64128 Len=0 TSval=2760409083 TSecr=4076745722
   22   0.000992   172.22.0.2 → 172.22.0.1   TCP 66 51242 → 80 [FIN, ACK] Seq=126 Ack=1 Win=64256 Len=0 TSval=2760409083 TSecr=4076745722
   23   0.001052   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   24   0.001087   172.22.0.2 → 172.22.0.1   TCP 54 51242 → 80 [RST] Seq=127 Win=0 Len=0
   25   0.001196   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   26   0.001242   172.22.0.2 → 172.22.0.1   TCP 54 51234 → 80 [RST] Seq=133 Win=0 Len=0
   27   0.001394   172.22.0.2 → 172.22.0.1   TCP 74 51260 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409084 TSecr=0 WS=128
   28   0.001420   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51260 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745723 TSecr=2760409084 WS=128
   29   0.001446   172.22.0.2 → 172.22.0.1   TCP 66 51260 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409084 TSecr=4076745723
   30   0.001756   172.22.0.2 → 172.22.0.1   HTTP 190 GET / HTTP/1.1 
   31   0.001781   172.22.0.1 → 172.22.0.2   TCP 66 80 → 51244 [ACK] Seq=1 Ack=125 Win=65152 Len=0 TSval=4076745723 TSecr=2760409084
   32   0.001901   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK 
   33   0.001921   172.22.0.2 → 172.22.0.1   TCP 66 51244 → 80 [ACK] Seq=125 Ack=165 Win=64128 Len=0 TSval=2760409084 TSecr=4076745723
   34   0.002148   172.22.0.2 → 172.22.0.1   HTTP 198 GET / HTTP/1.1 
   35   0.002162   172.22.0.1 → 172.22.0.2   TCP 66 80 → 51260 [ACK] Seq=1 Ack=133 Win=65152 Len=0 TSval=4076745724 TSecr=2760409085
   36   0.002178   172.22.0.2 → 172.22.0.1   TCP 66 51244 → 80 [RST, ACK] Seq=125 Ack=165 Win=64128 Len=0 TSval=2760409085 TSecr=4076745723
   37   0.002268   172.22.0.2 → 172.22.0.1   TCP 74 51274 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760409085 TSecr=0 WS=128
   38   0.002287   172.22.0.1 → 172.22.0.2   TCP 74 80 → 51274 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076745724 TSecr=2760409085 WS=128
   39   0.002306   172.22.0.2 → 172.22.0.1   TCP 66 51274 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760409085 TSecr=4076745724
   40   0.002508   172.22.0.1 → 172.22.0.2   HTTP 230 HTTP/1.1 200 OK
… 5174 more
```

</details>

## Mechanism: LOIC HTTP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, for 1.5 s
    A->>V: SYN, handshake
    A->>V: GET / with Host, Firefox 36-46 User-Agent, Accept */* only
    A->>V: FIN, no wait for the reply
    Note over A: sleep Delay+1 ms, then a new connection
  end
```

LOIC's HTTP mode runs one loop per thread: open a new TCP connection, send one GET built by Functions.RandomHttpHeader (only Host, User-Agent and Accept headers), close the socket without waiting for the reply when "Wait for reply" is off, sleep Delay+1 ms, repeat. Ten threads by default. What a detector keys on: one client sending far more HTTP requests per second to one server port than a browser does, each on a fresh connection. Rule 276 counts request segments per source, server and port per second (100). The lab emulates the C# loop in Python with the same headers and pacing knobs; the speed slider is set to 20 so 1.5 s of traffic fits under 1 MB.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 threads, for 1.5 s
    A->>V: SYN, handshake
    A->>V: GET / with Host, Firefox 36-46 User-Agent, Accept */* only
    A->>V: FIN, no wait for the reply
    Note over A: sleep Delay+1 ms, then a new connection
  end
```

Real capture of the emulator against a real server.

### References

- [LOIC HTTPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs) — the per-thread HTTP loop
- [LOIC Functions.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs) — RandomHttpHeader and RandomUserAgent
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"GET\" && http.user_agent contains \"Gecko/20100101 Firefox/\"", "min": 300, "claim": "LOIC GETs with a Firefox 36-46 user agent"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 300, "claim": "a new TCP connection per request"},
  {"filter": "http.request", "min": 150, "window": 1, "claim": "more than 150 requests within one second, above rule 276's 100 per second"},
  {"filter": "http.accept_language", "max": 0, "claim": "LOIC sends no Accept-Language header"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 5214 frames (1..20000)
- PASS 'http.request.method == "GET" && http.user_agent contains "Gecko/20100101 Firefox/"' matches 650 frame(s), expected 300..∞ [claim: LOIC GETs with a Firefox 36-46 user agent]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 650 frame(s), expected 300..∞ [claim: a new TCP connection per request]
- PASS 'http.request' matches 650 frame(s), at most 450 in any 1 s window, expected 150..∞ in 1 s [claim: more than 150 requests within one second, above rule 276's 100 per second]
- PASS 'http.accept_language' matches 0 frame(s), expected 0..0 [claim: LOIC sends no Accept-Language header]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule counts requests per second, so it needs a real TCP stack and a real server
- **Server/client:** nginx:1.27-alpine victim (returns 200 to everything); python:3.12-slim generator running loic_emu.py (stdlib)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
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
| [`docker-compose.yml`](../docker-compose.yml) | `e4d3b1482fa3535e…` | same |
| [`gen.sh`](../gen.sh) | `7196799fb1f7a690…` | same |
| [`loic_emu.py`](../loic_emu.py) | `1ad71d2825a5044f…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
loic_emu http: 10 threads, delay 20, 1.5 s: sent 650, connections 650, failed 0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`276.loic_http_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
