# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:00Z; regenerate with: cyberlab doc <lab> benign.pcap -->

A browser login (typo then success), browsing, a password change and one Basic-auth request; rules 1092301 and 1092302 stay silent.

| | |
|---|---|
| Mission | HTTP login brute force with THC-Hydra's request shapes against a web login page, and normal use of the same page |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `t1586-hydra` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:54:11Z |
| Frames | 86 (ether, pcap) |
| Duration | 1.407933 second (first packet 2026-12-05 20:54:05.905732 UTC) |
| Size | 10104 bytes |
| SHA-256 | `4583510661faabc0705888c33fb37edc4abfdb3c9a6952c34d7147eb8cb1707f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.27.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "51 frames" --> n1
  n1 -- "35 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `32:8e:a4:56:49:07` | `generator` (`python:3.12-slim`) | 51 | 35 | Docker, while the lab ran |
| Server | `172.27.0.1` | `06:af:1f:d7:f0:35` | `victim` (`nginx:1.27-alpine`) | 35 | 51 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

27 of 86 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 54856 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /login.php HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.201 s TCP 54870 → 80 [SYN]
  p0->>p1: [14] 0.201 s TCP POST /login.php HTTP/1.1
  p0->>p1: [16] 0.201 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [18] 0.201 s HTTP HTTP/1.1 200 OK
  p0->>p1: [23] 0.402 s TCP 54882 → 80 [SYN]
  p0->>p1: [26] 0.402 s TCP POST /login.php HTTP/1.1
  p0->>p1: [28] 0.402 s HTTP POST /login.php HTTP/1.1  (application/x-www-form-u…
  p1-->>p0: [30] 0.402 s HTTP HTTP/1.1 200 OK
  p0->>p1: [35] 0.603 s TCP 54912 → 80 [SYN]
  p0->>p1: [38] 0.603 s HTTP GET /index.php HTTP/1.1
  p1-->>p0: [40] 0.603 s HTTP HTTP/1.1 200 OK
  p0->>p1: [45] 0.804 s TCP 54916 → 80 [SYN]
  p0->>p1: [48] 0.804 s HTTP GET /index.php?q=password+reset+policy HTTP/1.1
  p1-->>p0: [50] 0.805 s HTTP HTTP/1.1 200 OK
  p0->>p1: [55] 1.006 s TCP 54924 → 80 [SYN]
  p0->>p1: [58] 1.006 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [60] 1.006 s HTTP HTTP/1.1 200 OK
  p0->>p1: [65] 1.206 s TCP 54936 → 80 [SYN]
  p0->>p1: [68] 1.207 s TCP POST /account/password HTTP/1.1
  p0->>p1: [70] 1.207 s HTTP POST /account/password HTTP/1.1  (application/x-www…
  p1-->>p0: [72] 1.207 s HTTP HTTP/1.1 200 OK
  p0->>p1: [77] 1.408 s TCP 54944 → 80 [SYN]
  p0->>p1: [80] 1.408 s HTTP GET /logout.php HTTP/1.1
  p1-->>p0: [82] 1.408 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 59 more frame(s) not drawn, 59 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3", "1.35", "1.4"]
  y-axis "frames"
  bar [10, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0, 10, 0, 0, 0, 10, 0, 0, 0, 10, 0, 0, 0, 12, 0, 0, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 70
  "HTTP" : 16
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:86 bytes:8704
  ip                                     frames:86 bytes:8704
    tcp                                  frames:86 bytes:8704
      http                               frames:16 bytes:3242
        data                             frames:8 bytes:1840
        urlencoded-form                  frames:3 bytes:330
          tcp.segments                   frames:3 bytes:330
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                35 3686 bytes      51 5018 bytes      86 8704 bytes     0.000000000         1.4079
```

Packets (first 40 of 86) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 54856 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200354333 TSecr=0 WS=1024
    2   0.000017   172.27.0.1 → 172.27.0.2   TCP 74 80 → 54856 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272703345 TSecr=3200354333 WS=1024
    3   0.000031   172.27.0.2 → 172.27.0.1   TCP 66 54856 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200354333 TSecr=1272703345
    4   0.000070   172.27.0.2 → 172.27.0.1   HTTP 201 GET /login.php HTTP/1.1 
    5   0.000073   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54856 [ACK] Seq=1 Ack=136 Win=65536 Len=0 TSval=1272703345 TSecr=3200354333
    6   0.000147   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
    7   0.000165   172.27.0.2 → 172.27.0.1   TCP 66 54856 → 80 [ACK] Seq=136 Ack=165 Win=64512 Len=0 TSval=3200354333 TSecr=1272703345
    8   0.000364   172.27.0.2 → 172.27.0.1   TCP 66 54856 → 80 [FIN, ACK] Seq=136 Ack=165 Win=64512 Len=0 TSval=3200354333 TSecr=1272703345
    9   0.000381   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54856 [FIN, ACK] Seq=165 Ack=137 Win=65536 Len=0 TSval=1272703345 TSecr=3200354333
   10   0.000391   172.27.0.2 → 172.27.0.1   TCP 66 54856 → 80 [ACK] Seq=137 Ack=166 Win=64512 Len=0 TSval=3200354333 TSecr=1272703345
   11   0.200952   172.27.0.2 → 172.27.0.1   TCP 74 54870 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200354534 TSecr=0 WS=1024
   12   0.200975   172.27.0.1 → 172.27.0.2   TCP 74 80 → 54870 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272703546 TSecr=3200354534 WS=1024
   13   0.200990   172.27.0.2 → 172.27.0.1   TCP 66 54870 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200354534 TSecr=1272703546
   14   0.201027   172.27.0.2 → 172.27.0.1   TCP 305 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   15   0.201030   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54870 [ACK] Seq=1 Ack=240 Win=65536 Len=0 TSval=1272703546 TSecr=3200354534
   16   0.201042   172.27.0.2 → 172.27.0.1   HTTP 112 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   17   0.201044   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54870 [ACK] Seq=1 Ack=286 Win=65536 Len=0 TSval=1272703546 TSecr=3200354534
   18   0.201105   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
   19   0.201121   172.27.0.2 → 172.27.0.1   TCP 66 54870 → 80 [ACK] Seq=286 Ack=165 Win=64512 Len=0 TSval=3200354534 TSecr=1272703546
   20   0.201257   172.27.0.2 → 172.27.0.1   TCP 66 54870 → 80 [FIN, ACK] Seq=286 Ack=165 Win=64512 Len=0 TSval=3200354534 TSecr=1272703546
   21   0.201270   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54870 [FIN, ACK] Seq=165 Ack=287 Win=65536 Len=0 TSval=1272703546 TSecr=3200354534
   22   0.201279   172.27.0.2 → 172.27.0.1   TCP 66 54870 → 80 [ACK] Seq=287 Ack=166 Win=64512 Len=0 TSval=3200354534 TSecr=1272703546
   23   0.401815   172.27.0.2 → 172.27.0.1   TCP 74 54882 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200354734 TSecr=0 WS=1024
   24   0.401845   172.27.0.1 → 172.27.0.2   TCP 74 80 → 54882 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272703747 TSecr=3200354734 WS=1024
   25   0.401865   172.27.0.2 → 172.27.0.1   TCP 66 54882 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200354735 TSecr=1272703747
   26   0.401910   172.27.0.2 → 172.27.0.1   TCP 305 POST /login.php HTTP/1.1  [TCP segment of a reassembled PDU]
   27   0.401922   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54882 [ACK] Seq=1 Ack=240 Win=65536 Len=0 TSval=1272703747 TSecr=3200354735
   28   0.401927   172.27.0.2 → 172.27.0.1   HTTP 113 POST /login.php HTTP/1.1  (application/x-www-form-urlencoded)
   29   0.401931   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54882 [ACK] Seq=1 Ack=287 Win=65536 Len=0 TSval=1272703747 TSecr=3200354735
   30   0.402009   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK 
   31   0.402017   172.27.0.2 → 172.27.0.1   TCP 66 54882 → 80 [ACK] Seq=287 Ack=165 Win=64512 Len=0 TSval=3200354735 TSecr=1272703747
   32   0.402172   172.27.0.2 → 172.27.0.1   TCP 66 54882 → 80 [FIN, ACK] Seq=287 Ack=165 Win=64512 Len=0 TSval=3200354735 TSecr=1272703747
   33   0.402203   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54882 [FIN, ACK] Seq=165 Ack=288 Win=65536 Len=0 TSval=1272703747 TSecr=3200354735
   34   0.402226   172.27.0.2 → 172.27.0.1   TCP 66 54882 → 80 [ACK] Seq=288 Ack=166 Win=64512 Len=0 TSval=3200354735 TSecr=1272703747
   35   0.603016   172.27.0.2 → 172.27.0.1   TCP 74 54912 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200354936 TSecr=0 WS=1024
   36   0.603047   172.27.0.1 → 172.27.0.2   TCP 74 80 → 54912 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272703948 TSecr=3200354936 WS=1024
   37   0.603067   172.27.0.2 → 172.27.0.1   TCP 66 54912 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200354936 TSecr=1272703948
   38   0.603114   172.27.0.2 → 172.27.0.1   HTTP 225 GET /index.php HTTP/1.1 
   39   0.603122   172.27.0.1 → 172.27.0.2   TCP 66 80 → 54912 [ACK] Seq=1 Ack=160 Win=65536 Len=0 TSval=1272703948 TSecr=3200354936
   40   0.603401   172.27.0.1 → 172.27.0.2   HTTP 230 HTTP/1.1 200 OK
… 46 more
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
  participant A as generator (browser-like client)
  participant V as victim
  A->>V: GET login page, 2 login POSTs, browsing, 1 Basic-auth GET (curl), 1 password-change POST
```

Normal use of the same page: no Hydra User-Agent and only 3 posts carrying a password field, under the threshold of 1092302. Both rules stay silent. Lab capture.

### References

- [THC-Hydra hydra-http-form.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http-form.c) — default User-Agent "Mozilla/5.0 (Hydra)"
- [THC-Hydra hydra-http.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http.c) — default User-Agent "Mozilla/4.0 (Hydra)"
- [T1586.001](https://attack.mitre.org/techniques/T1586/001/) — dataset label
- [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — password guessing

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 8},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "http.user_agent contains \"Hydra\"", "max": 0, "claim": "no Hydra User-Agent"},
  {"filter": "http.request.method == \"POST\" && http.file_data contains \"password=\"", "min": 2, "claim": "login and password-change posts present"},
  {"filter": "http.request.method == \"POST\" && http.file_data contains \"password=\"", "window": 60, "max": 9, "claim": "rule 1092302 threshold not reached"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 86 frames (1..10000)
- PASS 'http.request' matches 8 frame(s), expected 8..∞
- PASS 'http' matches 16 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'http.user_agent contains "Hydra"' matches 0 frame(s), expected 0..0 [claim: no Hydra User-Agent]
- PASS 'http.request.method == "POST" && http.file_data contains "password="' matches 3 frame(s), expected 2..∞ [claim: login and password-change posts present]
- PASS 'http.request.method == "POST" && http.file_data contains "password="' matches 3 frame(s), at most 3 in any 60 s window, expected 0..9 in 60 s [claim: rule 1092302 threshold not reached]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rate rule needs real server replies and timing
- **Server/client:** nginx:1.27-alpine answering 200 to every request; python:3.12-slim stdlib client (client.py)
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

Generator output (last 8 lines of [`benign.generator.log`](benign.generator.log)):

```text
login-page: 200
login-typo: 200
login-ok: 200
home: 200
search: 200
admin-basic: 200
change-password: 200
logout: 200
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`t1586-hydra`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
