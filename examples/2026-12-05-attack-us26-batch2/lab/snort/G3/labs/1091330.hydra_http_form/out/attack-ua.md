# attack-ua.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:03:40Z; regenerate with: cyberlab doc <lab> attack-ua.pcap -->

(mode attack-ua) — custom User-Agent replaces the default; more than 10 POSTs in 10 s.

| | |
|---|---|
| Mission | THC Hydra web-login brute force (default and custom User-Agent) and human logins |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1586](https://attack.mitre.org/techniques/T1586/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `1091330.hydra_http_form` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:03:39Z |
| Frames | 1077 (ether, pcap) |
| Duration | 2.995516 seconds (first packet 2026-12-05 21:03:22.813423 UTC) |
| Size | 118412 bytes |
| SHA-256 | `e374399c461a80a82b8955f2efa102ffa9e96af184084fc8b1a491715f2a57fc` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.28.0.1`** (lab service `victim`, `python:3.12-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>python:3.12-alpine"]
  end
  n0 -- "580 frames" --> n1
  n1 -- "497 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `d6:db:b9:39:38:28` | `generator` (built from `generator-image/`) | 580 | 497 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `6e:37:b2:19:2d:1a` | `victim` (`python:3.12-alpine`) | 497 | 580 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1586.001](https://attack.mitre.org/techniques/T1586/001/) | Compromise Accounts: Social Media Accounts and |
| ATT&CK technique | [T1586](https://attack.mitre.org/techniques/T1586/) | (metadata technique) |
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Password Guessing (attack.mitre.org, fetched 2026-12-05) |
| Other | — | vanhauser-thc/thc-hydra hydra-http-form.c ("Mozilla/5.0 (Hydra)") and hydra-http.c ("Mozilla/4.0 (Hydra)"), fetched 2026-12-05 |
| Other | — | ET Open 2011497 |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success

## What it contains

- **Protocol:** HTTP on TCP 80
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091330, 1091331
- **Mission scope:** lab traces for Snort 3 rule(s) 1091330, 1091331 (issue #91 batch 2, group G3)
- **Requested:** 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, attack-basic.pcap, attack-ua.pcap, benign.pcap

### Exchange

30 of 1077 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 54206 → 80 [SYN]
  p0->>p1: [4] 0.001 s TCP 54208 → 80 [SYN]
  p0->>p1: [7] 0.001 s TCP 54220 → 80 [SYN]
  p0->>p1: [10] 0.002 s TCP 54224 → 80 [SYN]
  p0->>p1: [13] 0.012 s HTTP GET /login HTTP/1.0
  p0->>p1: [15] 0.012 s HTTP GET /login HTTP/1.0
  p0->>p1: [16] 0.012 s HTTP GET /login HTTP/1.0
  p0->>p1: [17] 0.012 s HTTP GET /login HTTP/1.0
  p1-->>p0: [21] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [23] 0.013 s TCP HTTP/1.1 200 OK
  p1-->>p0: [25] 0.013 s TCP HTTP/1.1 200 OK
  p1-->>p0: [27] 0.013 s TCP HTTP/1.1 200 OK
  p1-->>p0: [29] 0.013 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [30] 0.013 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [33] 0.013 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [36] 0.013 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [47] 0.114 s TCP 54230 → 80 [SYN]
  p0->>p1: [50] 0.114 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p1-->>p0: [52] 0.164 s TCP HTTP/1.1 200 OK
  p1-->>p0: [54] 0.165 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [64] 0.213 s TCP 54244 → 80 [SYN]
  p0->>p1: [65] 0.213 s TCP 54246 → 80 [SYN]
  p0->>p1: [66] 0.214 s TCP 54268 → 80 [SYN]
  p0->>p1: [73] 0.214 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p0->>p1: [74] 0.214 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p0->>p1: [77] 0.214 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p1-->>p0: [79] 0.265 s TCP HTTP/1.1 200 OK
  p1-->>p0: [80] 0.265 s TCP HTTP/1.1 200 OK
  p1-->>p0: [82] 0.265 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [85] 0.265 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 1047 more frame(s) not drawn, 746 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8", "2.9"]
  y-axis "frames"
  bar [44, 12, 49, 47, 23, 32, 31, 51, 45, 28, 39, 39, 44, 46, 39, 40, 39, 44, 33, 28, 43, 46, 39, 40, 39, 44, 36, 19, 15, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 911
  "HTTP" : 166
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1077 bytes:101156
  ip                                     frames:1077 bytes:101156
    tcp                                  frames:1077 bytes:101156
      http                               frames:166 bytes:28345
        data-text-lines                  frames:82 bytes:12380
          tcp.segments                   frames:82 bytes:12380
        urlencoded-form                  frames:41 bytes:9666
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1               497 51 kB         580 49 kB        1077 101 kB        0.000000000         2.9955
```

Packets (first 40 of 1077) (`tshark -n -r attack-ua.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 54206 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707780296 TSecr=0 WS=1024
    2   0.000016   172.28.0.1 → 172.28.0.2   TCP 74 80 → 54206 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291929960 TSecr=707780296 WS=1024
    3   0.000028   172.28.0.2 → 172.28.0.1   TCP 66 54206 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707780296 TSecr=4291929960
    4   0.000724   172.28.0.2 → 172.28.0.1   TCP 74 54208 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707780297 TSecr=0 WS=1024
    5   0.000747   172.28.0.1 → 172.28.0.2   TCP 74 80 → 54208 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291929961 TSecr=707780297 WS=1024
    6   0.000762   172.28.0.2 → 172.28.0.1   TCP 66 54208 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707780297 TSecr=4291929961
    7   0.001297   172.28.0.2 → 172.28.0.1   TCP 74 54220 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707780298 TSecr=0 WS=1024
    8   0.001309   172.28.0.1 → 172.28.0.2   TCP 74 80 → 54220 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291929962 TSecr=707780298 WS=1024
    9   0.001319   172.28.0.2 → 172.28.0.1   TCP 66 54220 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707780298 TSecr=4291929962
   10   0.001836   172.28.0.2 → 172.28.0.1   TCP 74 54224 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707780298 TSecr=0 WS=1024
   11   0.001851   172.28.0.1 → 172.28.0.2   TCP 74 80 → 54224 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291929962 TSecr=707780298 WS=1024
   12   0.001863   172.28.0.2 → 172.28.0.1   TCP 66 54224 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707780298 TSecr=4291929962
   13   0.011850   172.28.0.2 → 172.28.0.1   HTTP 143 GET /login HTTP/1.0 
   14   0.011861   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54206 [ACK] Seq=1 Ack=78 Win=65536 Len=0 TSval=4291929972 TSecr=707780308
   15   0.011875   172.28.0.2 → 172.28.0.1   HTTP 143 GET /login HTTP/1.0 
   16   0.011876   172.28.0.2 → 172.28.0.1   HTTP 143 GET /login HTTP/1.0 
   17   0.011884   172.28.0.2 → 172.28.0.1   HTTP 143 GET /login HTTP/1.0 
   18   0.011886   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54224 [ACK] Seq=1 Ack=78 Win=65536 Len=0 TSval=4291929972 TSecr=707780308
   19   0.011893   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54208 [ACK] Seq=1 Ack=78 Win=65536 Len=0 TSval=4291929972 TSecr=707780308
   20   0.011898   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54220 [ACK] Seq=1 Ack=78 Win=65536 Len=0 TSval=4291929972 TSecr=707780308
   21   0.012415   172.28.0.1 → 172.28.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   22   0.012433   172.28.0.2 → 172.28.0.1   TCP 66 54206 → 80 [ACK] Seq=78 Ack=140 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   23   0.012623   172.28.0.1 → 172.28.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   24   0.012635   172.28.0.2 → 172.28.0.1   TCP 66 54224 → 80 [ACK] Seq=78 Ack=140 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   25   0.012744   172.28.0.1 → 172.28.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   26   0.012757   172.28.0.2 → 172.28.0.1   TCP 66 54208 → 80 [ACK] Seq=78 Ack=140 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   27   0.012898   172.28.0.1 → 172.28.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   28   0.012919   172.28.0.2 → 172.28.0.1   TCP 66 54220 → 80 [ACK] Seq=78 Ack=140 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   29   0.012923   172.28.0.1 → 172.28.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   30   0.012933   172.28.0.1 → 172.28.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   31   0.012938   172.28.0.2 → 172.28.0.1   TCP 66 54220 → 80 [ACK] Seq=78 Ack=272 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   32   0.012945   172.28.0.2 → 172.28.0.1   TCP 66 54206 → 80 [ACK] Seq=78 Ack=272 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   33   0.012959   172.28.0.1 → 172.28.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   34   0.012975   172.28.0.2 → 172.28.0.1   TCP 66 54208 → 80 [ACK] Seq=78 Ack=272 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   35   0.013000   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54206 [FIN, ACK] Seq=272 Ack=78 Win=65536 Len=0 TSval=4291929973 TSecr=707780309
   36   0.013025   172.28.0.1 → 172.28.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   37   0.013041   172.28.0.2 → 172.28.0.1   TCP 66 54224 → 80 [ACK] Seq=78 Ack=272 Win=64512 Len=0 TSval=707780309 TSecr=4291929973
   38   0.013041   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54208 [FIN, ACK] Seq=272 Ack=78 Win=65536 Len=0 TSval=4291929973 TSecr=707780309
   39   0.013067   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54224 [FIN, ACK] Seq=272 Ack=78 Win=65536 Len=0 TSval=4291929973 TSecr=707780309
   40   0.013139   172.28.0.1 → 172.28.0.2   TCP 66 80 → 54220 [FIN, ACK] Seq=272 Ack=78 Win=65536 Len=0 TSval=4291929974 TSecr=707780309
… 1037 more
```

</details>

## Mechanism: THC Hydra web-login brute force (default and custom User-Agent) and human logins

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success.

### In this trace

_`mechanism.md` has no `## attack-ua.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"Hydra\"", "max": 0, "claim": "custom User-Agent replaces the default"},
  {"filter": "http.request.method == \"POST\"", "window": 10, "min": 11, "claim": "more than 10 POSTs in 10 s"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1077 frames (1..20000)
- PASS 'http.user_agent contains "Hydra"' matches 0 frame(s), expected 0..0 [claim: custom User-Agent replaces the default]
- PASS 'http.request.method == "POST"' matches 41 frame(s), at most 41 in any 10 s window, expected 11..∞ in 10 s [claim: more than 10 POSTs in 10 s]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-ua"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-ua.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-ua.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rate rule needs real timing
- **Server/client:** victim python:3.12-alpine running app/login_app.py; generator alpine:3.22 with hydra
- **Command:** `cyberlab run <lab> attack-ua`
- **Environment:** `MODE=attack-ua`, `PCAP=attack-ua`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-ua.pcap tcp port 80` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/run.sh` |
| victim | `python:3.12-alpine` | `python /app/login_app.py` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-g3-1091330-hydra-generator:latest` | `sha256:7346f7520a35` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-alpine` | `sha256:99019a77a487` | `python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89` | linux/arm64/v8 |
| base `alpine:3.22` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `b716bfb8c20070b1…` | same |
| [`app/login_app.py`](../app/login_app.py) | `fea440ef2b78bcb7…` | same |
| [`gen/human.py`](../gen/human.py) | `db3951cb068deb18…` | same |
| [`gen/passwords.txt`](../gen/passwords.txt) | `19be97cce98c6868…` | same |
| [`gen/run.sh`](../gen/run.sh) | `c66caaff4d9a36c1…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `dd00d72e254d35cd…` | same |

Generator output (last 10 lines of [`attack-ua.generator.log`](attack-ua.generator.log)):

```text
Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak - Please do not use in military or secret service organizations, or for illegal purposes (this is non-binding, these *** ignore laws and ethics anyway).

Hydra (https://github.com/vanhauser-thc/thc-hydra) starting at 2026-12-05 21:03:22
[INFORMATION] escape sequence \: detected in module option, no parameter verification is performed.
[DATA] max 4 tasks per 1 server, overall 4 tasks, 41 login tries (l:1/p:41), ~11 tries per task
[DATA] attacking http-post-form://victim:80/login:user=^USER^&pass=^PASS^:H=User-Agent\: Mozilla/5.0 Firefox/128.0:F=Login failed
[80][http-post-form] host: victim   login: admin   password: letmein
1 of 1 target successfully completed, 1 valid password found
Hydra (https://github.com/vanhauser-thc/thc-hydra) finished at 2026-12-05 21:03:25
done attack-ua
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091330.hydra_http_form`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-ua` with the copy as `<lab-dir>`. It regenerates `out/attack-ua.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
