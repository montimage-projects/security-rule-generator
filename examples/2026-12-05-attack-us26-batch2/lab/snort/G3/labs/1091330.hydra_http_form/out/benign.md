# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:56:42Z; regenerate with: cyberlab doc <lab> benign.pcap -->

(mode benign) — human logins; human pace; no Hydra.

| | |
|---|---|
| Mission | THC Hydra web-login brute force (default and custom User-Agent) and human logins |
| Standards | [T1586.001](https://attack.mitre.org/techniques/T1586/001/), [T1586](https://attack.mitre.org/techniques/T1586/), [T1110.001](https://attack.mitre.org/techniques/T1110/001/) |
| Lab | `1091330.hydra_http_form` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:56:41Z |
| Frames | 187 (ether, pcap) |
| Duration | 21.222540 seconds (first packet 2026-12-05 20:56:04.938189 UTC) |
| Size | 21430 bytes |
| SHA-256 | `7b00cb46912818b59799a72cf49689e8f99550bb4c467f9a67f989e12756462a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.29.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.29.0.1`** (lab service `victim`, `python:3.12-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.29.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.29.0.1<br/>service victim<br/>python:3.12-alpine"]
  end
  n0 -- "94 frames" --> n1
  n1 -- "93 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.29.0.2` | `06:4f:5d:34:df:d2` | `generator` (built from `generator-image/`) | 94 | 93 | Docker, while the lab ran |
| Server | `172.29.0.1` | `7a:01:31:ed:3e:d7` | `victim` (`python:3.12-alpine`) | 93 | 94 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 187 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.29.0.2
  participant p1 as Server<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 34198 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.002 s TCP 34214 → 80 [SYN]
  p0->>p1: [16] 0.002 s HTTP GET /login HTTP/1.1
  p1-->>p0: [18] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.002 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 2.003 s TCP 34226 → 80 [SYN]
  p0->>p1: [28] 2.003 s TCP POST /login HTTP/1.1
  p0->>p1: [30] 2.003 s HTTP POST /login HTTP/1.1  (application/x-www-form-urlen…
  p1-->>p0: [32] 2.054 s TCP HTTP/1.1 200 OK
  p1-->>p0: [34] 2.054 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [39] 5.055 s TCP 34236 → 80 [SYN]
  p0->>p1: [42] 5.055 s TCP POST /login HTTP/1.1
  p0->>p1: [44] 5.055 s HTTP POST /login HTTP/1.1  (application/x-www-form-urlen…
  p1-->>p0: [46] 5.106 s TCP HTTP/1.1 200 OK
  p1-->>p0: [48] 5.106 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [53] 8.107 s TCP 41570 → 80 [SYN]
  p0->>p1: [56] 8.107 s HTTP GET /home HTTP/1.1
  p1-->>p0: [58] 8.108 s TCP HTTP/1.1 200 OK
  p1-->>p0: [60] 8.108 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [65] 9.109 s TCP 41580 → 80 [SYN]
  p0->>p1: [68] 9.109 s HTTP GET /reports HTTP/1.1
  p1-->>p0: [70] 9.109 s TCP HTTP/1.1 200 OK
  p1-->>p0: [72] 9.109 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [77] 10.110 s TCP 41596 → 80 [SYN]
  p0->>p1: [80] 10.110 s HTTP GET /settings HTTP/1.1
  p1-->>p0: [82] 10.111 s TCP HTTP/1.1 200 OK
  p1-->>p0: [84] 10.111 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 157 more frame(s) not drawn, 124 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21"]
  y-axis "frames"
  bar [24, 0, 14, 0, 0, 14, 0, 0, 12, 12, 12, 24, 0, 14, 0, 0, 25, 0, 0, 12, 12, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 157
  "HTTP" : 30
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:187 bytes:18414
  ip                                     frames:187 bytes:18414
    tcp                                  frames:187 bytes:18414
      http                               frames:30 bytes:4890
        data-text-lines                  frames:14 bytes:1632
          tcp.segments                   frames:14 bytes:1632
        urlencoded-form                  frames:4 bytes:365
          tcp.segments                   frames:4 bytes:365
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                93 9057 bytes      94 9357 bytes     187 18 kB         0.000000000        21.2225
```

Packets (first 40 of 187) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 34198 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321728445 TSecr=0 WS=1024
    2   0.000016   172.29.0.1 → 172.29.0.2   TCP 74 80 → 34198 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684522762 TSecr=2321728445 WS=1024
    3   0.000024   172.29.0.2 → 172.29.0.1   TCP 66 34198 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321728445 TSecr=684522762
    4   0.000048   172.29.0.2 → 172.29.0.1   HTTP 238 GET / HTTP/1.1 
    5   0.000051   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34198 [ACK] Seq=1 Ack=173 Win=65536 Len=0 TSval=684522762 TSecr=2321728445
    6   0.000917   172.29.0.1 → 172.29.0.2   TCP 204 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000945   172.29.0.2 → 172.29.0.1   TCP 66 34198 → 80 [ACK] Seq=173 Ack=139 Win=64512 Len=0 TSval=2321728446 TSecr=684522763
    8   0.000958   172.29.0.1 → 172.29.0.2   HTTP 98 HTTP/1.1 200 OK  (text/html)
    9   0.000962   172.29.0.2 → 172.29.0.1   TCP 66 34198 → 80 [ACK] Seq=173 Ack=171 Win=64512 Len=0 TSval=2321728446 TSecr=684522763
   10   0.000985   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34198 [FIN, ACK] Seq=171 Ack=173 Win=65536 Len=0 TSval=684522763 TSecr=2321728446
   11   0.001107   172.29.0.2 → 172.29.0.1   TCP 66 34198 → 80 [FIN, ACK] Seq=173 Ack=172 Win=64512 Len=0 TSval=2321728446 TSecr=684522763
   12   0.001117   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34198 [ACK] Seq=172 Ack=174 Win=65536 Len=0 TSval=684522763 TSecr=2321728446
   13   0.001501   172.29.0.2 → 172.29.0.1   TCP 74 34214 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321728447 TSecr=0 WS=1024
   14   0.001515   172.29.0.1 → 172.29.0.2   TCP 74 80 → 34214 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684522764 TSecr=2321728447 WS=1024
   15   0.001524   172.29.0.2 → 172.29.0.1   TCP 66 34214 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321728447 TSecr=684522764
   16   0.001543   172.29.0.2 → 172.29.0.1   HTTP 243 GET /login HTTP/1.1 
   17   0.001545   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34214 [ACK] Seq=1 Ack=178 Win=65536 Len=0 TSval=684522764 TSecr=2321728447
   18   0.001960   172.29.0.1 → 172.29.0.2   TCP 205 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.001980   172.29.0.2 → 172.29.0.1   TCP 66 34214 → 80 [ACK] Seq=178 Ack=140 Win=64512 Len=0 TSval=2321728447 TSecr=684522764
   20   0.001989   172.29.0.1 → 172.29.0.2   HTTP 198 HTTP/1.1 200 OK  (text/html)
   21   0.001992   172.29.0.2 → 172.29.0.1   TCP 66 34214 → 80 [ACK] Seq=178 Ack=272 Win=64512 Len=0 TSval=2321728447 TSecr=684522764
   22   0.002006   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34214 [FIN, ACK] Seq=272 Ack=178 Win=65536 Len=0 TSval=684522764 TSecr=2321728447
   23   0.002600   172.29.0.2 → 172.29.0.1   TCP 66 34214 → 80 [FIN, ACK] Seq=178 Ack=273 Win=64512 Len=0 TSval=2321728448 TSecr=684522764
   24   0.002610   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34214 [ACK] Seq=273 Ack=179 Win=65536 Len=0 TSval=684522765 TSecr=2321728448
   25   2.003192   172.29.0.2 → 172.29.0.1   TCP 74 34226 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321730448 TSecr=0 WS=1024
   26   2.003209   172.29.0.1 → 172.29.0.2   TCP 74 80 → 34226 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684524765 TSecr=2321730448 WS=1024
   27   2.003218   172.29.0.2 → 172.29.0.1   TCP 66 34226 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321730448 TSecr=684524765
   28   2.003240   172.29.0.2 → 172.29.0.1   TCP 313 POST /login HTTP/1.1  [TCP segment of a reassembled PDU]
   29   2.003241   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34226 [ACK] Seq=1 Ack=248 Win=65536 Len=0 TSval=684524765 TSecr=2321730448
   30   2.003253   172.29.0.2 → 172.29.0.1   HTTP 92 POST /login HTTP/1.1  (application/x-www-form-urlencoded)
   31   2.003254   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34226 [ACK] Seq=1 Ack=274 Win=65536 Len=0 TSval=684524765 TSecr=2321730448
   32   2.053919   172.29.0.1 → 172.29.0.2   TCP 204 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   33   2.053940   172.29.0.2 → 172.29.0.1   TCP 66 34226 → 80 [ACK] Seq=274 Ack=139 Win=64512 Len=0 TSval=2321730499 TSecr=684524816
   34   2.053952   172.29.0.1 → 172.29.0.2   HTTP 104 HTTP/1.1 200 OK  (text/html)
   35   2.053956   172.29.0.2 → 172.29.0.1   TCP 66 34226 → 80 [ACK] Seq=274 Ack=177 Win=64512 Len=0 TSval=2321730499 TSecr=684524816
   36   2.053988   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34226 [FIN, ACK] Seq=177 Ack=274 Win=65536 Len=0 TSval=684524816 TSecr=2321730499
   37   2.054185   172.29.0.2 → 172.29.0.1   TCP 66 34226 → 80 [FIN, ACK] Seq=274 Ack=178 Win=64512 Len=0 TSval=2321730499 TSecr=684524816
   38   2.054191   172.29.0.1 → 172.29.0.2   TCP 66 80 → 34226 [ACK] Seq=178 Ack=275 Win=65536 Len=0 TSval=684524816 TSecr=2321730499
   39   5.055001   172.29.0.2 → 172.29.0.1   TCP 74 34236 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321733500 TSecr=0 WS=1024
   40   5.055023   172.29.0.1 → 172.29.0.2   TCP 74 80 → 34236 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684527817 TSecr=2321733500 WS=1024
… 147 more
```

</details>

## Mechanism: THC Hydra web-login brute force (default and custom User-Agent) and human logins

**Who is who:** the client is the lab's `generator` service; the server is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

real THC Hydra (alpine package) against a lab login application: http-post-form with the default User-Agent, http-get Basic, http-post-form with H=User-Agent override; 41 passwords, 4 tasks, stop on success.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

_`mechanism.md` lists no references._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request.method == \"POST\"", "min": 4, "claim": "human logins"},
  {"filter": "http.request.method == \"POST\"", "window": 10, "max": 3, "claim": "human pace"},
  {"filter": "http.user_agent contains \"Hydra\"", "max": 0, "claim": "no Hydra"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 187 frames (1..20000)
- PASS 'http.request.method == "POST"' matches 4 frame(s), expected 4..∞ [claim: human logins]
- PASS 'http.request.method == "POST"' matches 4 frame(s), at most 2 in any 10 s window, expected 0..3 in 10 s [claim: human pace]
- PASS 'http.user_agent contains "Hydra"' matches 0 frame(s), expected 0..0 [claim: no Hydra]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rate rule needs real timing
- **Server/client:** victim python:3.12-alpine running app/login_app.py; generator alpine:3.22 with hydra
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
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

Generator output (last 2 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign done
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091330.hydra_http_form`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
