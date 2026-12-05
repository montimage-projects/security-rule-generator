# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:14Z; regenerate with: cyberlab doc <lab> attack.pcap -->

(mode attack) — Hydra default http-form User-Agent; password guesses; more than 10 POSTs in 10 s (rule 1091331 threshold).

| | |
|---|---|
| Mission | THC Hydra web-login brute force (default and custom User-Agent) and human logins |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1586](https://attack.mitre.org/techniques/T1586/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `1091330.hydra_http_form` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:13Z |
| Frames | 1077 (ether, pcap) |
| Duration | 2.884728 seconds (first packet 2026-12-05 20:54:56.521478 UTC) |
| Size | 117831 bytes |
| SHA-256 | `8441c2ab2dbdb3292c82cdaaef3140673587fd17f9356b34ee900cd04fbba968` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.29.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.29.0.1`** (lab service `victim`, `python:3.12-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.29.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.29.0.1<br/>service victim<br/>python:3.12-alpine"]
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
| Attacker | `172.29.0.2` | `92:3b:52:0b:40:70` | `generator` (built from `generator-image/`) | 580 | 497 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `96:c3:05:ba:8a:95` | `victim` (`python:3.12-alpine`) | 497 | 580 | Docker, while the lab ran |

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
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 49702 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 49704 → 80 [SYN]
  p0->>p1: [7] 0.001 s TCP 49706 → 80 [SYN]
  p0->>p1: [10] 0.001 s TCP 49718 → 80 [SYN]
  p0->>p1: [13] 0.011 s HTTP GET /login HTTP/1.0
  p0->>p1: [14] 0.011 s HTTP GET /login HTTP/1.0
  p0->>p1: [15] 0.011 s HTTP GET /login HTTP/1.0
  p0->>p1: [19] 0.011 s HTTP GET /login HTTP/1.0
  p1-->>p0: [21] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [23] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [25] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [27] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [28] 0.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [30] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [34] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [36] 0.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [47] 0.113 s TCP 49726 → 80 [SYN]
  p0->>p1: [50] 0.113 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p1-->>p0: [52] 0.163 s TCP HTTP/1.1 200 OK
  p1-->>p0: [54] 0.164 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [62] 0.212 s TCP 49736 → 80 [SYN]
  p0->>p1: [65] 0.212 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p0->>p1: [67] 0.212 s TCP 49748 → 80 [SYN]
  p0->>p1: [71] 0.212 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p0->>p1: [74] 0.213 s TCP 49762 → 80 [SYN]
  p0->>p1: [77] 0.213 s HTTP POST /login HTTP/1.0  (application/x-www-form-urlen…
  p1-->>p0: [79] 0.263 s TCP HTTP/1.1 200 OK
  p1-->>p0: [81] 0.263 s HTTP HTTP/1.1 200 OK  (text/html)
  p1-->>p0: [84] 0.263 s TCP HTTP/1.1 200 OK
  p1-->>p0: [86] 0.263 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 1047 more frame(s) not drawn, 746 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8"]
  y-axis "frames"
  bar [44, 12, 49, 47, 23, 32, 44, 50, 46, 35, 33, 44, 50, 46, 35, 33, 44, 50, 46, 35, 33, 44, 50, 46, 35, 33, 20, 15, 3]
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
eth                                      frames:1077 bytes:100575
  ip                                     frames:1077 bytes:100575
    tcp                                  frames:1077 bytes:100575
      http                               frames:166 bytes:27764
        data-text-lines                  frames:82 bytes:12380
          tcp.segments                   frames:82 bytes:12380
        urlencoded-form                  frames:41 bytes:9379
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1               497 51 kB         580 48 kB        1077 100 kB        0.000000000         2.8847
```

Packets (first 40 of 1077) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 49702 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321660028 TSecr=0 WS=1024
    2   0.000023   172.29.0.1 → 172.29.0.2   TCP 74 80 → 49702 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684454345 TSecr=2321660028 WS=1024
    3   0.000040   172.29.0.2 → 172.29.0.1   TCP 66 49702 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321660028 TSecr=684454345
    4   0.000433   172.29.0.2 → 172.29.0.1   TCP 74 49704 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321660029 TSecr=0 WS=1024
    5   0.000460   172.29.0.1 → 172.29.0.2   TCP 74 80 → 49704 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684454346 TSecr=2321660029 WS=1024
    6   0.000476   172.29.0.2 → 172.29.0.1   TCP 66 49704 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321660029 TSecr=684454346
    7   0.000752   172.29.0.2 → 172.29.0.1   TCP 74 49706 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321660029 TSecr=0 WS=1024
    8   0.000767   172.29.0.1 → 172.29.0.2   TCP 74 80 → 49706 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684454346 TSecr=2321660029 WS=1024
    9   0.000777   172.29.0.2 → 172.29.0.1   TCP 66 49706 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321660029 TSecr=684454346
   10   0.001112   172.29.0.2 → 172.29.0.1   TCP 74 49718 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321660030 TSecr=0 WS=1024
   11   0.001122   172.29.0.1 → 172.29.0.2   TCP 74 80 → 49718 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684454347 TSecr=2321660030 WS=1024
   12   0.001131   172.29.0.2 → 172.29.0.1   TCP 66 49718 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321660030 TSecr=684454347
   13   0.011138   172.29.0.2 → 172.29.0.1   HTTP 136 GET /login HTTP/1.0 
   14   0.011139   172.29.0.2 → 172.29.0.1   HTTP 136 GET /login HTTP/1.0 
   15   0.011145   172.29.0.2 → 172.29.0.1   HTTP 136 GET /login HTTP/1.0 
   16   0.011148   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49706 [ACK] Seq=1 Ack=71 Win=65536 Len=0 TSval=684454357 TSecr=2321660040
   17   0.011149   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49704 [ACK] Seq=1 Ack=71 Win=65536 Len=0 TSval=684454357 TSecr=2321660040
   18   0.011161   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49702 [ACK] Seq=1 Ack=71 Win=65536 Len=0 TSval=684454357 TSecr=2321660040
   19   0.011172   172.29.0.2 → 172.29.0.1   HTTP 136 GET /login HTTP/1.0 
   20   0.011189   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49718 [ACK] Seq=1 Ack=71 Win=65536 Len=0 TSval=684454357 TSecr=2321660040
   21   0.011522   172.29.0.1 → 172.29.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   22   0.011542   172.29.0.2 → 172.29.0.1   TCP 66 49706 → 80 [ACK] Seq=71 Ack=140 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   23   0.011713   172.29.0.1 → 172.29.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   24   0.011734   172.29.0.2 → 172.29.0.1   TCP 66 49704 → 80 [ACK] Seq=71 Ack=140 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   25   0.011911   172.29.0.1 → 172.29.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   26   0.011947   172.29.0.2 → 172.29.0.1   TCP 66 49702 → 80 [ACK] Seq=71 Ack=140 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   27   0.012033   172.29.0.1 → 172.29.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   28   0.012032   172.29.0.1 → 172.29.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   29   0.012040   172.29.0.2 → 172.29.0.1   TCP 66 49706 → 80 [ACK] Seq=71 Ack=272 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   30   0.012043   172.29.0.1 → 172.29.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   31   0.012050   172.29.0.2 → 172.29.0.1   TCP 66 49704 → 80 [ACK] Seq=71 Ack=272 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   32   0.012055   172.29.0.2 → 172.29.0.1   TCP 66 49718 → 80 [ACK] Seq=71 Ack=140 Win=64512 Len=0 TSval=2321660040 TSecr=684454357
   33   0.012074   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49706 [FIN, ACK] Seq=272 Ack=71 Win=65536 Len=0 TSval=684454358 TSecr=2321660040
   34   0.012111   172.29.0.1 → 172.29.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   35   0.012115   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49704 [FIN, ACK] Seq=272 Ack=71 Win=65536 Len=0 TSval=684454358 TSecr=2321660040
   36   0.012121   172.29.0.1 → 172.29.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   37   0.012126   172.29.0.2 → 172.29.0.1   TCP 66 49718 → 80 [ACK] Seq=71 Ack=272 Win=64512 Len=0 TSval=2321660041 TSecr=684454358
   38   0.012136   172.29.0.2 → 172.29.0.1   TCP 66 49702 → 80 [ACK] Seq=71 Ack=272 Win=64512 Len=0 TSval=2321660041 TSecr=684454358
   39   0.012165   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49718 [FIN, ACK] Seq=272 Ack=71 Win=65536 Len=0 TSval=684454358 TSecr=2321660041
   40   0.012233   172.29.0.1 → 172.29.0.2   TCP 66 80 → 49702 [FIN, ACK] Seq=272 Ack=71 Win=65536 Len=0 TSval=684454358 TSecr=2321660041
… 1037 more
```

</details>

## Mechanism: THC Hydra web-login brute force (default and custom User-Agent) and human logins

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success.

### In this trace

_`mechanism.md` has no `## attack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"(Hydra)\"", "min": 20, "claim": "Hydra default http-form User-Agent"},
  {"filter": "http.request.method == \"POST\"", "min": 20, "claim": "password guesses"},
  {"filter": "http.request.method == \"POST\"", "window": 10, "min": 11, "claim": "more than 10 POSTs in 10 s (rule 1091331 threshold)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1077 frames (1..20000)
- PASS 'http.user_agent contains "(Hydra)"' matches 83 frame(s), expected 20..∞ [claim: Hydra default http-form User-Agent]
- PASS 'http.request.method == "POST"' matches 41 frame(s), expected 20..∞ [claim: password guesses]
- PASS 'http.request.method == "POST"' matches 41 frame(s), at most 41 in any 10 s window, expected 11..∞ in 10 s [claim: more than 10 POSTs in 10 s (rule 1091331 threshold)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rate rule needs real timing
- **Server/client:** victim python:3.12-alpine running app/login_app.py; generator alpine:3.22 with hydra
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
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
| [`gen/run.sh`](../gen/run.sh) | `b78ec426d5a5d5c8…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `dd00d72e254d35cd…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak - Please do not use in military or secret service organizations, or for illegal purposes (this is non-binding, these *** ignore laws and ethics anyway).

Hydra (https://github.com/vanhauser-thc/thc-hydra) starting at 2026-12-05 20:54:56
[DATA] max 4 tasks per 1 server, overall 4 tasks, 41 login tries (l:1/p:41), ~11 tries per task
[DATA] attacking http-post-form://victim:80/login:user=^USER^&pass=^PASS^:F=Login failed
[80][http-post-form] host: victim   login: admin   password: letmein
1 of 1 target successfully completed, 1 valid password found
Hydra (https://github.com/vanhauser-thc/thc-hydra) finished at 2026-12-05 20:54:59
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091330.hydra_http_form`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
