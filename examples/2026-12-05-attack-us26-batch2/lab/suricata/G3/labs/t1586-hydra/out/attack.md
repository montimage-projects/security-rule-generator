# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:00Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Http-post-form + http-get: 25 form posts and 5 Basic-auth guesses with Hydra User-Agents; rule 1092301 fires; rule 1092302 (>= 10 password posts in 60 s) fires.

| | |
|---|---|
| Mission | HTTP login brute force with THC-Hydra's request shapes against a web login page, and normal use of the same page |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `t1586-hydra` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:53:59Z |
| Frames | 360 (ether, pcap) |
| Duration | 6.027716 seconds (first packet 2026-12-05 20:53:49.279159 UTC) |
| Size | 40422 bytes |
| SHA-256 | `b58e18d5c6d3c0bd33c83e3f937d84d677df4b6892aeda0c5b7fc07dc2bc6f17` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.27.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "211 frames" --> n1
  n1 -- "149 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `2e:6a:4d:97:f7:9a` | `generator` (`python:3.12-slim`) | 211 | 149 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `b6:09:d6:7a:48:1b` | `victim` (`nginx:1.27-alpine`) | 149 | 211 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1586.001](https://attack.mitre.org/techniques/T1586/001/) | Compromise Accounts: Social Media Accounts (attack.mitre.org, dataset label) |
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing (attack.mitre.org) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** thc-hydra hydra-http-form.c (User-Agent "Mozilla/5.0 (Hydra)", form POST) and hydra-http.c (User-Agent "Mozilla/4.0 (Hydra)", Basic auth) → a stdlib client replays those request shapes (emulator, not the hydra binary)

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80
- **Made for:** suricata-rule-generator (issue #91 batch 2, writer suricata-G3): test_rule.sh --attack/--benign for rules 1092301, 1092302
- **Mission scope:** HTTP form and Basic-auth password guessing with THC-Hydra wire behaviour, for Suricata rules 1092301 and 1092302
- **Requested:** 2026-12-05: suricata-G3 request → attack.pcap, benign.pcap

### Exchange

30 of 360 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 37938 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 37950 → 80 [SYN]
  p0->>p1: [14] 0.201 s TCP POST /login.php HTTP/1.1
  p0->>p1: [16] 0.201 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [18] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [23] 0.402 s TCP 37964 → 80 [SYN]
  p0->>p1: [26] 0.402 s TCP POST /login.php HTTP/1.1
  p0->>p1: [28] 0.402 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [30] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [35] 0.603 s TCP 37974 → 80 [SYN]
  p0->>p1: [38] 0.603 s TCP POST /login.php HTTP/1.1
  p0->>p1: [40] 0.603 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [42] 0.603 s HTTP HTTP/1.1 200 OK
  p0->>p1: [47] 0.804 s TCP 37988 → 80 [SYN]
  p0->>p1: [50] 0.804 s TCP POST /login.php HTTP/1.1
  p0->>p1: [52] 0.804 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [54] 0.804 s HTTP HTTP/1.1 200 OK
  p0->>p1: [59] 1.004 s TCP 38004 → 80 [SYN]
  p0->>p1: [62] 1.004 s TCP POST /login.php HTTP/1.1
  p0->>p1: [64] 1.004 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [66] 1.005 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 1.205 s TCP 38014 → 80 [SYN]
  p0->>p1: [74] 1.205 s TCP POST /login.php HTTP/1.1
  p0->>p1: [76] 1.205 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [78] 1.206 s HTTP HTTP/1.1 200 OK
  p0->>p1: [83] 1.406 s TCP 38030 → 80 [SYN]
  p0->>p1: [86] 1.406 s TCP POST /login.php HTTP/1.1
  p0->>p1: [88] 1.406 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  Note over p0,p1: 330 more frame(s) not drawn, 242 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [34, 24, 36, 24, 36, 24, 36, 24, 36, 24, 32, 20, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 298
  "HTTP" : 62
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:360 bytes:34638
  ip                                     frames:360 bytes:34638
    tcp                                  frames:360 bytes:34638
      http                               frames:62 bytes:10874
        data                             frames:31 bytes:7130
        urlencoded-form                  frames:25 bytes:2720
          tcp.segments                   frames:25 bytes:2720
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1               149 15 kB         211 19 kB         360 34 kB         0.000000000         6.0277
```

Packets (first 40 of 360) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 37938 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200337706 TSecr=0 WS=1024
    2   0.000024   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37938 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272686718 TSecr=3200337706 WS=1024
    3   0.000039   172.27.0.2 → 172.27.0.1   TCP 66 37938 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200337706 TSecr=1272686718
    4   0.000097   172.27.0.2 → 172.27.0.1   HTTP 140 GET /login.php HTTP/1.1 
    5   0.000106   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37938 [ACK] Seq=1 Ack=75 Win=65536 Len=0 TSval=1272686718 TSecr=3200337706
    6   0.000161   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000175   172.27.0.2 → 172.27.0.1   TCP 66 37938 → 80 [ACK] Seq=75 Ack=165 Win=64512 Len=0 TSval=3200337706 TSecr=1272686718
    8   0.000397   172.27.0.2 → 172.27.0.1   TCP 66 37938 → 80 [FIN, ACK] Seq=75 Ack=165 Win=64512 Len=0 TSval=3200337707 TSecr=1272686718
    9   0.000415   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37938 [FIN, ACK] Seq=165 Ack=76 Win=65536 Len=0 TSval=1272686719 TSecr=3200337707
   10   0.000425   172.27.0.2 → 172.27.0.1   TCP 66 37938 → 80 [ACK] Seq=76 Ack=166 Win=64512 Len=0 TSval=3200337707 TSecr=1272686719
   11   0.201061   172.27.0.2 → 172.27.0.1   TCP 74 37950 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200337907 TSecr=0 WS=1024
   12   0.201091   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37950 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272686919 TSecr=3200337907 WS=1024
   13   0.201108   172.27.0.2 → 172.27.0.1   TCP 66 37950 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200337907 TSecr=1272686919
   14   0.201152   172.27.0.2 → 172.27.0.1   TCP 210 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   15   0.201159   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37950 [ACK] Seq=1 Ack=145 Win=65536 Len=0 TSval=1272686919 TSecr=3200337907
   16   0.201176   172.27.0.2 → 172.27.0.1   HTTP 108 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   17   0.201180   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37950 [ACK] Seq=1 Ack=187 Win=65536 Len=0 TSval=1272686919 TSecr=3200337907
   18   0.201226   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
   19   0.201244   172.27.0.2 → 172.27.0.1   TCP 66 37950 → 80 [ACK] Seq=187 Ack=165 Win=64512 Len=0 TSval=3200337907 TSecr=1272686919
   20   0.201426   172.27.0.2 → 172.27.0.1   TCP 66 37950 → 80 [FIN, ACK] Seq=187 Ack=165 Win=64512 Len=0 TSval=3200337908 TSecr=1272686919
   21   0.201447   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37950 [FIN, ACK] Seq=165 Ack=188 Win=65536 Len=0 TSval=1272686920 TSecr=3200337908
   22   0.201456   172.27.0.2 → 172.27.0.1   TCP 66 37950 → 80 [ACK] Seq=188 Ack=166 Win=64512 Len=0 TSval=3200337908 TSecr=1272686920
   23   0.402115   172.27.0.2 → 172.27.0.1   TCP 74 37964 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200338108 TSecr=0 WS=1024
   24   0.402135   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37964 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272687120 TSecr=3200338108 WS=1024
   25   0.402147   172.27.0.2 → 172.27.0.1   TCP 66 37964 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200338108 TSecr=1272687120
   26   0.402177   172.27.0.2 → 172.27.0.1   TCP 210 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.402180   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37964 [ACK] Seq=1 Ack=145 Win=65536 Len=0 TSval=1272687120 TSecr=3200338108
   28   0.402193   172.27.0.2 → 172.27.0.1   HTTP 110 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   29   0.402195   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37964 [ACK] Seq=1 Ack=189 Win=65536 Len=0 TSval=1272687120 TSecr=3200338108
   30   0.402273   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
   31   0.402293   172.27.0.2 → 172.27.0.1   TCP 66 37964 → 80 [ACK] Seq=189 Ack=165 Win=64512 Len=0 TSval=3200338108 TSecr=1272687120
   32   0.402416   172.27.0.2 → 172.27.0.1   TCP 66 37964 → 80 [FIN, ACK] Seq=189 Ack=165 Win=64512 Len=0 TSval=3200338109 TSecr=1272687120
   33   0.402428   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37964 [FIN, ACK] Seq=165 Ack=190 Win=65536 Len=0 TSval=1272687121 TSecr=3200338109
   34   0.402437   172.27.0.2 → 172.27.0.1   TCP 66 37964 → 80 [ACK] Seq=190 Ack=166 Win=64512 Len=0 TSval=3200338109 TSecr=1272687121
   35   0.602910   172.27.0.2 → 172.27.0.1   TCP 74 37974 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200338309 TSecr=0 WS=1024
   36   0.602930   172.27.0.1 → 172.27.0.2   TCP 74 80 → 37974 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272687321 TSecr=3200338309 WS=1024
   37   0.602943   172.27.0.2 → 172.27.0.1   TCP 66 37974 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200338309 TSecr=1272687321
   38   0.602970   172.27.0.2 → 172.27.0.1   TCP 210 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   39   0.602973   172.27.0.1 → 172.27.0.2   TCP 66 80 → 37974 [ACK] Seq=1 Ack=145 Win=65536 Len=0 TSval=1272687321 TSecr=3200338309
   40   0.602982   172.27.0.2 → 172.27.0.1   HTTP 110 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
… 320 more
```

</details>

## Mechanism: THC-Hydra HTTP password guessing

**Who is who:** the attacker is the lab's `generator` service, a stdlib HTTP client replaying THC-Hydra's request shapes; the victim is the `victim` service, nginx answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as generator (Hydra emulator)
  participant V as victim (nginx)
  loop 25 guesses
    A->>V: POST /login.php username=admin&password=<guess> (User-Agent Mozilla/5.0 (Hydra))
    V-->>A: 200
  end
  loop 5 guesses
    A->>V: GET /admin/ Authorization Basic (User-Agent Mozilla/4.0 (Hydra))
    V-->>A: 200
  end
```

Hydra sends one login attempt per request with a fixed default User-Agent that names the tool (hydra-http-form.c adds "Mozilla/5.0 (Hydra)", hydra-http.c writes "Mozilla/4.0 (Hydra)"). A detector keys on that User-Agent (rule 1092301) and, independent of the header, on many password posts from one source in a short window (rule 1092302: 10 in 60 s). This lab replays those request shapes with a stdlib client (not the hydra binary) against a real nginx.

### In this trace

```mermaid
sequenceDiagram
  participant A as generator
  participant V as victim
  A->>V: 1 GET + 25 POST /login.php + 5 GET /admin/ (Hydra User-Agents), 0.2 s apart
```

Rules 1092301 and 1092302 fire. Lab capture.

### References

- [THC-Hydra hydra-http-form.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http-form.c) — default User-Agent "Mozilla/5.0 (Hydra)"
- [THC-Hydra hydra-http.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http.c) — default User-Agent "Mozilla/4.0 (Hydra)"
- [T1586.001](https://attack.mitre.org/techniques/T1586/001/) — dataset label
- [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — password guessing

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"(Hydra)\"", "min": 31, "claim": "every request carries a Hydra User-Agent (hydra-http-form.c, hydra-http.c)"},
  {"filter": "http.request.method == \"POST\" && http.file_data contains \"password=\"", "min": 25, "claim": "25 password guesses posted to /login.php"},
  {"filter": "http.request.method == \"POST\" && http.file_data contains \"password=\"", "window": 60, "min": 10, "claim": "rule 1092302: at least 10 password posts in 60 s"},
  {"filter": "http.authorization", "min": 5, "claim": "5 Basic-auth guesses (http-get module)"},
  {"filter": "http.response", "min": 31},
  {"filter": "http", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 360 frames (1..10000)
- PASS 'http.user_agent contains "(Hydra)"' matches 31 frame(s), expected 31..∞ [claim: every request carries a Hydra User-Agent (hydra-http-form.c, hydra-http.c)]
- PASS 'http.request.method == "POST" && http.file_data contains "password="' matches 25 frame(s), expected 25..∞ [claim: 25 password guesses posted to /login.php]
- PASS 'http.request.method == "POST" && http.file_data contains "password="' matches 25 frame(s), at most 25 in any 60 s window, expected 10..∞ in 60 s [claim: rule 1092302: at least 10 password posts in 60 s]
- PASS 'http.authorization' matches 5 frame(s), expected 5..∞ [claim: 5 Basic-auth guesses (http-get module)]
- PASS 'http.response' matches 31 frame(s), expected 31..∞
- PASS 'http' matches 62 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the rate rule needs real server replies and timing
- **Server/client:** nginx:1.27-alpine answering 200 to every request; python:3.12-slim stdlib client (client.py)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/client.py victim /lab/payloads/attack.jsonl` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`client.py`](../client.py) | `c99fd9481b2822fc…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `b58101b8bc8e0ea9…` | same |
| [`nginx.conf`](../nginx.conf) | `99e080523ec8d94a…` | same |
| [`payloads/attack.jsonl`](../payloads/attack.jsonl) | `afcf75afff53dacb…` | same |
| [`payloads/benign.jsonl`](../payloads/benign.jsonl) | `e0b486e2deb1b4f3…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
hydra-form-16: 200
hydra-form-17: 200
hydra-form-18: 200
hydra-form-19: 200
hydra-form-20: 200
hydra-form-21: 200
hydra-form-22: 200
hydra-form-23: 200
hydra-form-24: 200
hydra-form-25: 200
hydra-basic-1: 200
hydra-basic-2: 200
hydra-basic-3: 200
hydra-basic-4: 200
hydra-basic-5: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1586-hydra`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
