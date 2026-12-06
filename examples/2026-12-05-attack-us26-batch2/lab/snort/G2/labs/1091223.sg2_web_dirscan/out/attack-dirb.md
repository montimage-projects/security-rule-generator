# attack-dirb.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:25Z; regenerate with: cyberlab doc <lab> attack-dirb.pcap -->

Dirb: ~4614 GETs, mostly 404; rules 1091223 (dirb UA+probe) / 1091224 (404 burst); fire.

| | |
|---|---|
| Mission | Web content discovery with dirb and gobuster against nginx (attack) vs browser-like page views (benign), for Snort 3 rules |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `1091223.sg2_web_dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:23Z |
| Frames | 9271 (ether, pcap) |
| Duration | 0.309681 seconds (first packet 2026-12-05 20:45:19.888143 UTC) |
| Size | 4521791 bytes |
| SHA-256 | `4fb97a07e16f9435c46de4b0eb09555d6dbb944e2da75113f3a0757e17836823` |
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
  n0 -- "4638 frames" --> n1
  n1 -- "4633 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.2` | `de:6c:b4:c0:42:57` | `generator` (`snortg2/kali-tools:20261205`) | 4638 | 4633 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `3e:08:a6:21:84:5a` | `victim` (`snortg2/kali-tools:20261205`) | 4633 | 4638 | Docker, while the lab ran |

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

30 of 9271 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 51452 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /randomfile1 HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [8] 0.000 s HTTP GET /frand2 HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [10] 0.003 s HTTP GET /.bash_history HTTP/1.1
  p1-->>p0: [11] 0.003 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [12] 0.004 s HTTP GET /.bashrc HTTP/1.1
  p1-->>p0: [13] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [14] 0.004 s HTTP GET /.cache HTTP/1.1
  p1-->>p0: [15] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [16] 0.004 s HTTP GET /.config HTTP/1.1
  p1-->>p0: [17] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [18] 0.004 s HTTP GET /.cvs HTTP/1.1
  p1-->>p0: [19] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [20] 0.004 s HTTP GET /.cvsignore HTTP/1.1
  p1-->>p0: [21] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [22] 0.004 s HTTP GET /.forward HTTP/1.1
  p1-->>p0: [23] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [24] 0.004 s HTTP GET /.git/HEAD HTTP/1.1
  p1-->>p0: [25] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [26] 0.004 s HTTP GET /.history HTTP/1.1
  p1-->>p0: [27] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [28] 0.004 s HTTP GET /.hta HTTP/1.1
  p1-->>p0: [29] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [30] 0.004 s HTTP GET /.htaccess HTTP/1.1
  p1-->>p0: [31] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [32] 0.004 s HTTP GET /.htpasswd HTTP/1.1
  p1-->>p0: [33] 0.004 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [34] 0.004 s HTTP GET /.listing HTTP/1.1
  Note over p0,p1: 9241 more frame(s) not drawn, 38 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3"]
  y-axis "frames"
  bar [596, 770, 689, 431, 338, 399, 558, 500, 548, 436, 403, 552, 554, 734, 1054, 709]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 9228
  "TCP" : 43
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:9271 bytes:4373431
  ip                                     frames:9271 bytes:4373431
    tcp                                  frames:9271 bytes:4373431
      http                               frames:9228 bytes:4370513
        data-text-lines                  frames:4614 bytes:3513386
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1              4633 3514 kB      4638 858 kB       9271 4373 kB       0.000000000         0.3097
```

Packets (first 40 of 9271) (`tshark -n -r attack-dirb.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 51452 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321083395 TSecr=0 WS=1024
    2   0.000013   172.29.0.1 → 172.29.0.2   TCP 74 80 → 51452 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=683877712 TSecr=2321083395 WS=1024
    3   0.000020   172.29.0.2 → 172.29.0.1   TCP 66 51452 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321083395 TSecr=683877712
    4   0.000050   172.29.0.2 → 172.29.0.1   HTTP 190 GET /randomfile1 HTTP/1.1 
    5   0.000052   172.29.0.1 → 172.29.0.2   TCP 66 80 → 51452 [ACK] Seq=1 Ack=125 Win=65536 Len=0 TSval=683877712 TSecr=2321083395
    6   0.000267   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
    7   0.000331   172.29.0.2 → 172.29.0.1   TCP 66 51452 → 80 [ACK] Seq=125 Ack=697 Win=64512 Len=0 TSval=2321083395 TSecr=683877712
    8   0.000499   172.29.0.2 → 172.29.0.1   HTTP 185 GET /frand2 HTTP/1.1 
    9   0.000556   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   10   0.003392   172.29.0.2 → 172.29.0.1   HTTP 192 GET /.bash_history HTTP/1.1 
   11   0.003484   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   12   0.003525   172.29.0.2 → 172.29.0.1   HTTP 186 GET /.bashrc HTTP/1.1 
   13   0.003588   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   14   0.003615   172.29.0.2 → 172.29.0.1   HTTP 185 GET /.cache HTTP/1.1 
   15   0.003651   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   16   0.003671   172.29.0.2 → 172.29.0.1   HTTP 186 GET /.config HTTP/1.1 
   17   0.003704   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   18   0.003723   172.29.0.2 → 172.29.0.1   HTTP 183 GET /.cvs HTTP/1.1 
   19   0.003757   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   20   0.003778   172.29.0.2 → 172.29.0.1   HTTP 189 GET /.cvsignore HTTP/1.1 
   21   0.003809   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   22   0.003828   172.29.0.2 → 172.29.0.1   HTTP 187 GET /.forward HTTP/1.1 
   23   0.003858   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   24   0.003876   172.29.0.2 → 172.29.0.1   HTTP 188 GET /.git/HEAD HTTP/1.1 
   25   0.003903   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   26   0.003922   172.29.0.2 → 172.29.0.1   HTTP 187 GET /.history HTTP/1.1 
   27   0.003952   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   28   0.003971   172.29.0.2 → 172.29.0.1   HTTP 183 GET /.hta HTTP/1.1 
   29   0.004001   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   30   0.004020   172.29.0.2 → 172.29.0.1   HTTP 188 GET /.htaccess HTTP/1.1 
   31   0.004057   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   32   0.004077   172.29.0.2 → 172.29.0.1   HTTP 188 GET /.htpasswd HTTP/1.1 
   33   0.004105   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   34   0.004124   172.29.0.2 → 172.29.0.1   HTTP 187 GET /.listing HTTP/1.1 
   35   0.004150   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   36   0.004311   172.29.0.2 → 172.29.0.1   HTTP 188 GET /.listings HTTP/1.1 
   37   0.004350   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   38   0.004377   172.29.0.2 → 172.29.0.1   HTTP 193 GET /.mysql_history HTTP/1.1 
   39   0.004417   172.29.0.1 → 172.29.0.2   HTTP 762 HTTP/1.1 404 Not Found  (text/html)
   40   0.004442   172.29.0.2 → 172.29.0.1   HTTP 186 GET /.passwd HTTP/1.1
… 9231 more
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
  participant S as dirb
  participant W as nginx
  S->>W: ~4614 GETs (one per word)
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
  {"filter": "http.request", "min": 4000, "claim": "one request per word of dirb common.txt (4614 words)"},
  {"filter": "http.response.code == 404", "min": 4000, "claim": "most words are not found"},
  {"filter": "tcp.port == 80", "min": 8000, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 9271 frames (1..300000)
- PASS 'http.request' matches 4614 frame(s), expected 4000..∞ [claim: one request per word of dirb common.txt (4614 words)]
- PASS 'http.response.code == 404' matches 4607 frame(s), expected 4000..∞ [claim: most words are not found]
- PASS 'tcp.port == 80' matches 9271 frame(s), expected 8000..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-dirb"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-dirb.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-dirb.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> attack-dirb`
- **Environment:** `MODE=attack-dirb`, `PCAP=attack-dirb`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-dirb.pcap tcp port 80` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim attack-dirb` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh attack-dirb` |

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

Generator output (last 15 lines of [`attack-dirb.generator.log`](attack-dirb.generator.log)):

```text

GENERATED WORDS: 4612

---- Scanning URL: http://172.29.0.1/ ----
==> DIRECTORY: http://172.29.0.1/admin/
==> DIRECTORY: http://172.29.0.1/css/
==> DIRECTORY: http://172.29.0.1/images/
+ http://172.29.0.1/index.html (CODE:200|SIZE:149)
==> DIRECTORY: http://172.29.0.1/js/
==> DIRECTORY: http://172.29.0.1/products/
+ http://172.29.0.1/robots.txt (CODE:200|SIZE:32)

-----------------
END_TIME: Sat Dec  5 20:45:20 2026
DOWNLOADED: 4612 - FOUND: 2
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091223.sg2_web_dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-dirb` with the copy as `<lab-dir>`. It regenerates `out/attack-dirb.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
