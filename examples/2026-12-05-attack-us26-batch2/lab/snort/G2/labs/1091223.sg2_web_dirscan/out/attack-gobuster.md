# attack-gobuster.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:39Z; regenerate with: cyberlab doc <lab> attack-gobuster.pcap -->

Gobuster dir: ~4614 GETs with User-Agent gobuster/3.8.2; rules 1091225 (UA) / 1091224 (404 burst); fire.

| | |
|---|---|
| Mission | Web content discovery with dirb and gobuster against nginx (attack) vs browser-like page views (benign), for Snort 3 rules |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `1091223.sg2_web_dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:37Z |
| Frames | 9339 (ether, pcap) |
| Duration | 0.375026 seconds (first packet 2026-12-05 20:45:33.211871 UTC) |
| Size | 2569876 bytes |
| SHA-256 | `cc17e8075b19f076ed9f18393c18788d1d23c3f5cf7f9992643f8a5d4198f3d9` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.29.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) attacks **Victim `172.29.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.29.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Victim<br/>172.29.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "4687 frames" --> n1
  n1 -- "4652 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.2` | `9e:96:2a:6b:b4:ba` | `generator` (`snortg2/kali-tools:20261205`) | 4687 | 4652 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `56:71:57:45:46:8a` | `victim` (`snortg2/kali-tools:20261205`) | 4652 | 4687 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Active Scanning: Wordlist Scanning (attack.mitre.org/techniques/T1595/003/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1595.003 (wordlist scanning of web content, tools Dirb, GoBuster named on the page) → dirb 2.22 and gobuster 3.8.2 dir mode with the dirb common.txt wordlist

## What it contains

- **Protocol:** HTTP over TCP 80
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** web application / directory brute-force scanning (T1595.003) over HTTP; nginx
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack-dirb.pcap, attack-gobuster.pcap, benign.pcap

### Exchange

30 of 9339 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 58268 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.001 s HTTP GET /fa10459a-fbc0-4fa9-a661-455020e6a695 HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [10] 0.001 s HTTP GET /.config HTTP/1.1
  p0->>p1: [11] 0.002 s TCP 58284 → 80 [SYN]
  p1-->>p0: [13] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [15] 0.002 s TCP 58300 → 80 [SYN]
  p0->>p1: [16] 0.002 s TCP 58304 → 80 [SYN]
  p0->>p1: [21] 0.002 s TCP 58320 → 80 [SYN]
  p0->>p1: [24] 0.002 s HTTP GET /.hta HTTP/1.1
  p0->>p1: [26] 0.002 s HTTP GET /.bash_history HTTP/1.1
  p0->>p1: [28] 0.002 s HTTP GET /.history HTTP/1.1
  p0->>p1: [29] 0.002 s TCP 58334 → 80 [SYN]
  p1-->>p0: [30] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [31] 0.002 s TCP 58344 → 80 [SYN]
  p0->>p1: [32] 0.002 s HTTP GET /.forward HTTP/1.1
  p0->>p1: [34] 0.002 s HTTP GET /.cvsignore HTTP/1.1
  p0->>p1: [40] 0.002 s TCP 58342 → 80 [SYN]
  p0->>p1: [41] 0.002 s HTTP GET /.cvs HTTP/1.1
  p0->>p1: [42] 0.002 s TCP 58352 → 80 [SYN]
  p0->>p1: [47] 0.002 s HTTP GET /.cache HTTP/1.1
  p0->>p1: [49] 0.002 s TCP 58358 → 80 [SYN]
  p0->>p1: [51] 0.002 s HTTP GET /.htaccess HTTP/1.1
  p1-->>p0: [54] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p1-->>p0: [55] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [57] 0.002 s TCP 58374 → 80 [SYN]
  p1-->>p0: [58] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p1-->>p0: [61] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  Note over p0,p1: 9309 more frame(s) not drawn, 96 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36"]
  y-axis "frames"
  bar [875, 855, 771, 805, 817, 763, 800, 787, 816, 644, 849, 507, 0, 10, 0, 0, 0, 0, 40]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 9230
  "TCP" : 109
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:9339 bytes:2420428
  ip                                     frames:9339 bytes:2420428
    tcp                                  frames:9339 bytes:2420428
      http                               frames:9230 bytes:2413026
        data-text-lines                  frames:4615 bytes:1675652
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1              4652 1678 kB      4687 742 kB       9339 2420 kB       0.000000000         0.3750
```

Packets (first 40 of 9339) (`tshark -n -r attack-gobuster.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 58268 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096719 TSecr=0 WS=1024
    2   0.000031   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58268 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891036 TSecr=2321096719 WS=1024
    3   0.000049   172.29.0.2 → 172.29.0.1   TCP 66 58268 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096719 TSecr=683891036
    4   0.000366   172.29.0.2 → 172.29.0.1   HTTP 153 GET / HTTP/1.1 
    5   0.000379   172.29.0.1 → 172.29.0.2   TCP 66 80 → 58268 [ACK] Seq=1 Ack=88 Win=65536 Len=0 TSval=683891036 TSecr=2321096719
    6   0.000619   172.29.0.1 → 172.29.0.2   HTTP 442 HTTP/1.1 200 OK  (text/html)
    7   0.000673   172.29.0.2 → 172.29.0.1   TCP 66 58268 → 80 [ACK] Seq=88 Ack=377 Win=64512 Len=0 TSval=2321096719 TSecr=683891036
    8   0.000928   172.29.0.2 → 172.29.0.1   HTTP 189 GET /fa10459a-fbc0-4fa9-a661-455020e6a695 HTTP/1.1 
    9   0.001034   172.29.0.1 → 172.29.0.2   HTTP 363 HTTP/1.1 404 Not Found  (text/html)
   10   0.001461   172.29.0.2 → 172.29.0.1   HTTP 160 GET /.config HTTP/1.1 
   11   0.001515   172.29.0.2 → 172.29.0.1   TCP 74 58284 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096720 TSecr=0 WS=1024
   12   0.001530   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58284 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891037 TSecr=2321096720 WS=1024
   13   0.001530   172.29.0.1 → 172.29.0.2   HTTP 363 HTTP/1.1 404 Not Found  (text/html)
   14   0.001540   172.29.0.2 → 172.29.0.1   TCP 66 58284 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096720 TSecr=683891037
   15   0.001549   172.29.0.2 → 172.29.0.1   TCP 74 58300 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096720 TSecr=0 WS=1024
   16   0.001563   172.29.0.2 → 172.29.0.1   TCP 74 58304 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096720 TSecr=0 WS=1024
   17   0.001575   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58300 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891037 TSecr=2321096720 WS=1024
   18   0.001580   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58304 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891037 TSecr=2321096720 WS=1024
   19   0.001589   172.29.0.2 → 172.29.0.1   TCP 66 58300 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096720 TSecr=683891037
   20   0.001589   172.29.0.2 → 172.29.0.1   TCP 66 58304 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096720 TSecr=683891037
   21   0.001599   172.29.0.2 → 172.29.0.1   TCP 74 58320 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096720 TSecr=0 WS=1024
   22   0.001607   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58320 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891037 TSecr=2321096720 WS=1024
   23   0.001611   172.29.0.2 → 172.29.0.1   TCP 66 58320 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096720 TSecr=683891037
   24   0.001654   172.29.0.2 → 172.29.0.1   HTTP 157 GET /.hta HTTP/1.1 
   25   0.001658   172.29.0.1 → 172.29.0.2   TCP 66 80 → 58304 [ACK] Seq=1 Ack=92 Win=65536 Len=0 TSval=683891037 TSecr=2321096720
   26   0.001692   172.29.0.2 → 172.29.0.1   HTTP 166 GET /.bash_history HTTP/1.1 
   27   0.001694   172.29.0.1 → 172.29.0.2   TCP 66 80 → 58300 [ACK] Seq=1 Ack=101 Win=65536 Len=0 TSval=683891038 TSecr=2321096721
   28   0.001704   172.29.0.2 → 172.29.0.1   HTTP 161 GET /.history HTTP/1.1 
   29   0.001745   172.29.0.2 → 172.29.0.1   TCP 74 58334 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096721 TSecr=0 WS=1024
   30   0.001752   172.29.0.1 → 172.29.0.2   HTTP 363 HTTP/1.1 404 Not Found  (text/html)
   31   0.001756   172.29.0.2 → 172.29.0.1   TCP 74 58344 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096721 TSecr=0 WS=1024
   32   0.001757   172.29.0.2 → 172.29.0.1   HTTP 161 GET /.forward HTTP/1.1 
   33   0.001757   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58334 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891038 TSecr=2321096721 WS=1024
   34   0.001759   172.29.0.2 → 172.29.0.1   HTTP 163 GET /.cvsignore HTTP/1.1 
   35   0.001760   172.29.0.1 → 172.29.0.2   TCP 74 80 → 58344 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683891038 TSecr=2321096721 WS=1024
   36   0.001763   172.29.0.1 → 172.29.0.2   TCP 66 80 → 58320 [ACK] Seq=1 Ack=98 Win=65536 Len=0 TSval=683891038 TSecr=2321096721
   37   0.001764   172.29.0.2 → 172.29.0.1   TCP 66 58344 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096721 TSecr=683891038
   38   0.001767   172.29.0.1 → 172.29.0.2   TCP 66 80 → 58284 [ACK] Seq=1 Ack=96 Win=65536 Len=0 TSval=683891038 TSecr=2321096721
   39   0.001768   172.29.0.2 → 172.29.0.1   TCP 66 58334 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321096721 TSecr=683891038
   40   0.001771   172.29.0.2 → 172.29.0.1   TCP 74 58342 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321096721 TSecr=0 WS=1024
… 9299 more
```

</details>

## Mechanism: wordlist web scanning (T1595.003)

**Who is who:** `generator` = scanner (dirb 2.22 or gobuster 3.8.2, Kali packages), `victim` = nginx on TCP 80. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant S as dirb / gobuster
  participant W as nginx :80
  S->>W: GET /<random> (not-found calibration)
  loop every word of common.txt
    S->>W: GET /<word>
    W-->>S: 404 (most) or 200/301/403
  end
```

Both tools request one path per wordlist entry as fast as the server answers; almost every answer is 404.

### In this trace

```mermaid
sequenceDiagram
  participant S as gobuster (10 threads)
  participant W as nginx
  S->>W: ~4614 GETs, User-Agent gobuster/3.8.2
  W-->>S: mostly 404
```

### References

- [MITRE ATT&CK T1595.003](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster](https://github.com/OJ/gobuster)
- [dirb](https://dirb.sourceforge.net/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.user_agent contains \"gobuster/\"", "min": 4000, "claim": "gobuster default User-Agent gobuster/<version> (libgobuster)"},
  {"filter": "http.response.code == 404", "min": 4000},
  {"filter": "tcp.port == 80", "min": 8000, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 9339 frames (1..300000)
- PASS 'http.user_agent contains "gobuster/"' matches 4615 frame(s), expected 4000..∞ [claim: gobuster default User-Agent gobuster/<version> (libgobuster)]
- PASS 'http.response.code == 404' matches 4607 frame(s), expected 4000..∞
- PASS 'tcp.port == 80' matches 9339 frame(s), expected 8000..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-gobuster"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-gobuster.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-gobuster.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> attack-gobuster`
- **Environment:** `MODE=attack-gobuster`, `PCAP=attack-gobuster`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-gobuster.pcap tcp port 80` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim attack-gobuster` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh attack-gobuster` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `snortg2/kali-tools:20261205` | `sha256:1b3a473103e2` | — | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `b8531ad0ea3df71b…` | same |
| [`gen.sh`](../gen.sh) | `3cd8b107e106e3b0…` | same |
| [`victim.sh`](../victim.sh) | `dbee84d05b93a37c…` | same |

Generator output (last 8 lines of [`attack-gobuster.generator.log`](attack-gobuster.generator.log)):

```text
victim=172.29.0.1 mode=attack-gobuster
admin                (Status: 301) [Size: 162] [--> http://172.29.0.1/admin/]
css                  (Status: 301) [Size: 162] [--> http://172.29.0.1/css/]
images               (Status: 301) [Size: 162] [--> http://172.29.0.1/images/]
index.html           (Status: 200) [Size: 149]
js                   (Status: 301) [Size: 162] [--> http://172.29.0.1/js/]
products             (Status: 301) [Size: 162] [--> http://172.29.0.1/products/]
robots.txt           (Status: 200) [Size: 32]
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091223.sg2_web_dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-gobuster` with the copy as `<lab-dir>`. It regenerates `out/attack-gobuster.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
