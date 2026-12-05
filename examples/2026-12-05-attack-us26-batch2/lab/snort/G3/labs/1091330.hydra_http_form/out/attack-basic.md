# attack-basic.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:37Z; regenerate with: cyberlab doc <lab> attack-basic.pcap -->

(mode attack-basic) — Hydra http-get User-Agent; Basic guesses.

| | |
|---|---|
| Mission | THC Hydra web-login brute force (default and custom User-Agent) and human logins |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1586](https://attack.mitre.org/techniques/T1586/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `1091330.hydra_http_form` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:36Z |
| Frames | 532 (ether, pcap) |
| Duration | 1.112861 second (first packet 2026-12-05 20:55:20.528114 UTC) |
| Size | 57752 bytes |
| SHA-256 | `0c6687321fca372a195fb8446466329117319639f317ce16cd506fc5db15066a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.31.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.31.0.1`** (lab service `victim`, `python:3.12-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.31.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.31.0.1<br/>service victim<br/>python:3.12-alpine"]
  end
  n0 -- "287 frames" --> n1
  n1 -- "245 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.31.0.2` | `fa:79:b0:a5:d8:b6` | `generator` (built from `generator-image/`) | 287 | 245 | Docker, while the lab ran |
| Victim | `172.31.0.1` | `36:48:e5:d0:27:50` | `victim` (`python:3.12-alpine`) | 245 | 287 | Docker, while the lab ran |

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

30 of 532 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.31.0.2
  participant p1 as Victim<br/>172.31.0.1
  p0->>p1: [1] 0.000 s TCP 53626 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /admin/ HTTP/1.1
  p0->>p1: [6] 0.000 s TCP 53638 → 80 [SYN]
  p0->>p1: [9] 0.000 s HTTP GET /admin/ HTTP/1.1
  p0->>p1: [11] 0.000 s TCP 53652 → 80 [SYN]
  p0->>p1: [12] 0.000 s TCP 53654 → 80 [SYN]
  p0->>p1: [17] 0.000 s HTTP GET /admin/ HTTP/1.1
  p0->>p1: [18] 0.000 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [21] 0.001 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [23] 0.001 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p1-->>p0: [25] 0.001 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [28] 0.001 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p1-->>p0: [31] 0.002 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [33] 0.002 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p1-->>p0: [36] 0.002 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [38] 0.002 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p0->>p1: [47] 0.102 s TCP 53684 → 80 [SYN]
  p0->>p1: [50] 0.102 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [52] 0.102 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [54] 0.102 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p0->>p1: [63] 0.112 s TCP 53686 → 80 [SYN]
  p0->>p1: [64] 0.112 s TCP 53688 → 80 [SYN]
  p0->>p1: [65] 0.112 s TCP 53690 → 80 [SYN]
  p0->>p1: [72] 0.112 s HTTP GET /admin/ HTTP/1.1
  p0->>p1: [73] 0.112 s HTTP GET /admin/ HTTP/1.1
  p0->>p1: [76] 0.112 s HTTP GET /admin/ HTTP/1.1
  p1-->>p0: [78] 0.112 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [80] 0.112 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  p1-->>p0: [83] 0.113 s TCP HTTP/1.1 401 Unauthorized
  p1-->>p0: [85] 0.113 s HTTP HTTP/1.1 401 Unauthorized  (text/html)
  Note over p0,p1: 502 more frame(s) not drawn, 367 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1"]
  y-axis "frames"
  bar [44, 0, 49, 3, 49, 3, 48, 3, 49, 3, 49, 3, 49, 3, 49, 3, 48, 4, 48, 4, 18, 1, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 450
  "HTTP" : 82
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:532 bytes:49216
  ip                                     frames:532 bytes:49216
    tcp                                  frames:532 bytes:49216
      http                               frames:82 bytes:11322
        data-text-lines                  frames:41 bytes:3239
          tcp.segments                   frames:41 bytes:3239
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.31.0.2           <-> 172.31.0.1               245 24 kB         287 24 kB         532 49 kB         0.000000000         1.1129
```

Packets (first 40 of 532) (`tshark -n -r attack-basic.pcap`):

```text
    1   0.000000   172.31.0.2 → 172.31.0.1   TCP 74 53626 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1848074453 TSecr=0 WS=1024
    2   0.000019   172.31.0.1 → 172.31.0.2   TCP 74 80 → 53626 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1310945443 TSecr=1848074453 WS=1024
    3   0.000034   172.31.0.2 → 172.31.0.1   TCP 66 53626 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1848074453 TSecr=1310945443
    4   0.000069   172.31.0.2 → 172.31.0.1   HTTP 199 GET /admin/ HTTP/1.1 
    5   0.000074   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53626 [ACK] Seq=1 Ack=134 Win=65536 Len=0 TSval=1310945443 TSecr=1848074453
    6   0.000153   172.31.0.2 → 172.31.0.1   TCP 74 53638 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1848074453 TSecr=0 WS=1024
    7   0.000167   172.31.0.1 → 172.31.0.2   TCP 74 80 → 53638 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1310945443 TSecr=1848074453 WS=1024
    8   0.000178   172.31.0.2 → 172.31.0.1   TCP 66 53638 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1848074453 TSecr=1310945443
    9   0.000206   172.31.0.2 → 172.31.0.1   HTTP 199 GET /admin/ HTTP/1.1 
   10   0.000210   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53638 [ACK] Seq=1 Ack=134 Win=65536 Len=0 TSval=1310945443 TSecr=1848074453
   11   0.000236   172.31.0.2 → 172.31.0.1   TCP 74 53652 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1848074453 TSecr=0 WS=1024
   12   0.000237   172.31.0.2 → 172.31.0.1   TCP 74 53654 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1848074453 TSecr=0 WS=1024
   13   0.000261   172.31.0.1 → 172.31.0.2   TCP 74 80 → 53654 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1310945443 TSecr=1848074453 WS=1024
   14   0.000261   172.31.0.1 → 172.31.0.2   TCP 74 80 → 53652 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1310945443 TSecr=1848074453 WS=1024
   15   0.000284   172.31.0.2 → 172.31.0.1   TCP 66 53654 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1848074453 TSecr=1310945443
   16   0.000284   172.31.0.2 → 172.31.0.1   TCP 66 53652 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1848074453 TSecr=1310945443
   17   0.000341   172.31.0.2 → 172.31.0.1   HTTP 199 GET /admin/ HTTP/1.1 
   18   0.000342   172.31.0.2 → 172.31.0.1   HTTP 199 GET /admin/ HTTP/1.1 
   19   0.000349   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53654 [ACK] Seq=1 Ack=134 Win=65536 Len=0 TSval=1310945443 TSecr=1848074453
   20   0.000349   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53652 [ACK] Seq=1 Ack=134 Win=65536 Len=0 TSval=1310945443 TSecr=1848074453
   21   0.001014   172.31.0.1 → 172.31.0.2   TCP 251 HTTP/1.1 401 Unauthorized  [TCP segment of a reassembled PDU]
   22   0.001047   172.31.0.2 → 172.31.0.1   TCP 66 53626 → 80 [ACK] Seq=134 Ack=186 Win=64512 Len=0 TSval=1848074454 TSecr=1310945444
   23   0.001163   172.31.0.1 → 172.31.0.2   HTTP 79 HTTP/1.1 401 Unauthorized  (text/html)
   24   0.001175   172.31.0.2 → 172.31.0.1   TCP 66 53626 → 80 [ACK] Seq=134 Ack=199 Win=64512 Len=0 TSval=1848074454 TSecr=1310945444
   25   0.001313   172.31.0.1 → 172.31.0.2   TCP 251 HTTP/1.1 401 Unauthorized  [TCP segment of a reassembled PDU]
   26   0.001331   172.31.0.2 → 172.31.0.1   TCP 66 53638 → 80 [ACK] Seq=134 Ack=186 Win=64512 Len=0 TSval=1848074454 TSecr=1310945444
   27   0.001429   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53626 [FIN, ACK] Seq=199 Ack=134 Win=65536 Len=0 TSval=1310945444 TSecr=1848074454
   28   0.001464   172.31.0.1 → 172.31.0.2   HTTP 79 HTTP/1.1 401 Unauthorized  (text/html)
   29   0.001487   172.31.0.2 → 172.31.0.1   TCP 66 53638 → 80 [ACK] Seq=134 Ack=199 Win=64512 Len=0 TSval=1848074455 TSecr=1310945445
   30   0.001633   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53638 [FIN, ACK] Seq=199 Ack=134 Win=65536 Len=0 TSval=1310945445 TSecr=1848074455
   31   0.001802   172.31.0.1 → 172.31.0.2   TCP 251 HTTP/1.1 401 Unauthorized  [TCP segment of a reassembled PDU]
   32   0.001828   172.31.0.2 → 172.31.0.1   TCP 66 53652 → 80 [ACK] Seq=134 Ack=186 Win=64512 Len=0 TSval=1848074455 TSecr=1310945445
   33   0.001852   172.31.0.1 → 172.31.0.2   HTTP 79 HTTP/1.1 401 Unauthorized  (text/html)
   34   0.001859   172.31.0.2 → 172.31.0.1   TCP 66 53652 → 80 [ACK] Seq=134 Ack=199 Win=64512 Len=0 TSval=1848074455 TSecr=1310945445
   35   0.001980   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53652 [FIN, ACK] Seq=199 Ack=134 Win=65536 Len=0 TSval=1310945445 TSecr=1848074455
   36   0.002126   172.31.0.1 → 172.31.0.2   TCP 251 HTTP/1.1 401 Unauthorized  [TCP segment of a reassembled PDU]
   37   0.002159   172.31.0.2 → 172.31.0.1   TCP 66 53654 → 80 [ACK] Seq=134 Ack=186 Win=64512 Len=0 TSval=1848074455 TSecr=1310945445
   38   0.002176   172.31.0.1 → 172.31.0.2   HTTP 79 HTTP/1.1 401 Unauthorized  (text/html)
   39   0.002184   172.31.0.2 → 172.31.0.1   TCP 66 53654 → 80 [ACK] Seq=134 Ack=199 Win=64512 Len=0 TSval=1848074455 TSecr=1310945445
   40   0.002207   172.31.0.1 → 172.31.0.2   TCP 66 80 → 53654 [FIN, ACK] Seq=199 Ack=134 Win=65536 Len=0 TSval=1310945445 TSecr=1848074455
… 492 more
```

</details>

## Mechanism: THC Hydra web-login brute force (default and custom User-Agent) and human logins

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success.

### In this trace

_`mechanism.md` has no `## attack-basic.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"(Hydra)\"", "min": 10, "claim": "Hydra http-get User-Agent"},
  {"filter": "http.authorization", "min": 10, "claim": "Basic guesses"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 532 frames (1..20000)
- PASS 'http.user_agent contains "(Hydra)"' matches 41 frame(s), expected 10..∞ [claim: Hydra http-get User-Agent]
- PASS 'http.authorization' matches 41 frame(s), expected 10..∞ [claim: Basic guesses]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-basic"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-basic.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-basic.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rate rule needs real timing
- **Server/client:** victim python:3.12-alpine running app/login_app.py; generator alpine:3.22 with hydra
- **Command:** `cyberlab run <lab> attack-basic`
- **Environment:** `MODE=attack-basic`, `PCAP=attack-basic`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-basic.pcap tcp port 80` (network of `service:victim`) |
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

Generator output (last 9 lines of [`attack-basic.generator.log`](attack-basic.generator.log)):

```text
Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak - Please do not use in military or secret service organizations, or for illegal purposes (this is non-binding, these *** ignore laws and ethics anyway).

Hydra (https://github.com/vanhauser-thc/thc-hydra) starting at 2026-12-05 20:55:20
[DATA] max 4 tasks per 1 server, overall 4 tasks, 41 login tries (l:1/p:41), ~11 tries per task
[DATA] attacking http-get://victim:80/admin/
[80][http-get] host: victim   login: admin   password: letmein
1 of 1 target successfully completed, 1 valid password found
Hydra (https://github.com/vanhauser-thc/thc-hydra) finished at 2026-12-05 20:55:21
done attack-basic
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091330.hydra_http_form`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-basic` with the copy as `<lab-dir>`. It regenerates `out/attack-basic.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
