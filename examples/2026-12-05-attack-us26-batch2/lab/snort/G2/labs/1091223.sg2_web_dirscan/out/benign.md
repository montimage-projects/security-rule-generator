# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:45:58Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Page views with two 404; all stay silent.

| | |
|---|---|
| Mission | Web content discovery with dirb and gobuster against nginx (attack) vs browser-like page views (benign), for Snort 3 rules |
| Standards | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) |
| Lab | `1091223.sg2_web_dirscan` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:57Z |
| Frames | 180 (ether, pcap) |
| Duration | 5.015674 seconds (first packet 2026-12-05 20:45:47.133988 UTC) |
| Size | 30912 bytes |
| SHA-256 | `afc9789e6b40d5dd80b61009d77d4ddde955139164d98f0242f899a4a65de623` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.28.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "106 frames" --> n1
  n1 -- "74 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `06:b8:38:9f:63:83` | `generator` (`snortg2/kali-tools:20261205`) | 106 | 74 | Docker, while the lab ran |
| Server | `172.28.0.1` | `22:37:31:17:83:c4` | `victim` (`snortg2/kali-tools:20261205`) | 74 | 106 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 180 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 50166 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.001 s HTTP GET /css/site.css HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [10] 0.001 s HTTP GET /js/app.js HTTP/1.1
  p1-->>p0: [11] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [12] 0.001 s HTTP GET /images/logo.png HTTP/1.1
  p1-->>p0: [13] 0.002 s TCP HTTP/1.1 200 OK
  p1-->>p0: [14] 0.002 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [16] 0.002 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [17] 0.002 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [21] 0.006 s TCP 50174 → 80 [SYN]
  p0->>p1: [24] 0.006 s HTTP GET /about.html HTTP/1.1
  p1-->>p0: [26] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.314 s TCP 50178 → 80 [SYN]
  p0->>p1: [34] 0.314 s HTTP GET /contact.html HTTP/1.1
  p1-->>p0: [36] 0.315 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [41] 0.621 s TCP 50182 → 80 [SYN]
  p0->>p1: [44] 0.621 s HTTP GET /products/ HTTP/1.1
  p1-->>p0: [46] 0.621 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [51] 0.928 s TCP 50196 → 80 [SYN]
  p0->>p1: [54] 0.928 s HTTP GET /products/item1.html HTTP/1.1
  p1-->>p0: [56] 0.928 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 1.236 s TCP 50210 → 80 [SYN]
  p0->>p1: [64] 1.236 s HTTP GET /products/item2.html HTTP/1.1
  p1-->>p0: [66] 1.236 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [71] 1.542 s TCP 50222 → 80 [SYN]
  p0->>p1: [74] 1.543 s HTTP GET /robots.txt HTTP/1.1
  p1-->>p0: [76] 1.543 s HTTP HTTP/1.1 200 OK  (text/plain)
  Note over p0,p1: 150 more frame(s) not drawn, 114 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [30, 10, 0, 10, 10, 0, 10, 10, 0, 10, 0, 0, 0, 0, 0, 30, 0, 10, 10, 0, 10, 10, 0, 10, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 132
  "HTTP" : 48
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:180 bytes:28008
  ip                                     frames:180 bytes:28008
    tcp                                  frames:180 bytes:28008
      http                               frames:48 bytes:16144
        data-text-lines                  frames:20 bytes:8162
        media                            frames:4 bytes:2440
          tcp.segments                   frames:2 bytes:1796
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                74 16 kB         106 11 kB         180 28 kB         0.000000000         5.0157
```

Packets (first 40 of 180) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 50166 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706724617 TSecr=0 WS=1024
    2   0.000029   172.28.0.1 → 172.28.0.2   TCP 74 80 → 50166 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290874281 TSecr=706724617 WS=1024
    3   0.000050   172.28.0.2 → 172.28.0.1   TCP 66 50166 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706724617 TSecr=4290874281
    4   0.000110   172.28.0.2 → 172.28.0.1   HTTP 233 GET / HTTP/1.1 
    5   0.000116   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50166 [ACK] Seq=1 Ack=168 Win=65536 Len=0 TSval=4290874281 TSecr=706724617
    6   0.000434   172.28.0.1 → 172.28.0.2   HTTP 445 HTTP/1.1 200 OK  (text/html)
    7   0.000473   172.28.0.2 → 172.28.0.1   TCP 66 50166 → 80 [ACK] Seq=168 Ack=380 Win=64512 Len=0 TSval=706724617 TSecr=4290874281
    8   0.000655   172.28.0.2 → 172.28.0.1   HTTP 245 GET /css/site.css HTTP/1.1 
    9   0.000884   172.28.0.1 → 172.28.0.2   HTTP 323 HTTP/1.1 200 OK  (text/css)
   10   0.001045   172.28.0.2 → 172.28.0.1   HTTP 242 GET /js/app.js HTTP/1.1 
   11   0.001270   172.28.0.1 → 172.28.0.2   HTTP 322 HTTP/1.1 200 OK  (application/javascript)
   12   0.001396   172.28.0.2 → 172.28.0.1   HTTP 248 GET /images/logo.png HTTP/1.1 
   13   0.001609   172.28.0.1 → 172.28.0.2   TCP 1514 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   14   0.001663   172.28.0.1 → 172.28.0.2   HTTP 898 HTTP/1.1 200 OK  (image/png)
   15   0.001675   172.28.0.2 → 172.28.0.1   TCP 66 50166 → 80 [ACK] Seq=705 Ack=3173 Win=70656 Len=0 TSval=706724619 TSecr=4290874283
   16   0.001746   172.28.0.2 → 172.28.0.1   HTTP 244 GET /favicon.ico HTTP/1.1 
   17   0.001930   172.28.0.1 → 172.28.0.2   HTTP 360 HTTP/1.1 404 Not Found  (text/html)
   18   0.002003   172.28.0.2 → 172.28.0.1   TCP 66 50166 → 80 [FIN, ACK] Seq=883 Ack=3467 Win=73728 Len=0 TSval=706724619 TSecr=4290874283
   19   0.002032   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50166 [FIN, ACK] Seq=3467 Ack=884 Win=65536 Len=0 TSval=4290874283 TSecr=706724619
   20   0.002055   172.28.0.2 → 172.28.0.1   TCP 66 50166 → 80 [ACK] Seq=884 Ack=3468 Win=73728 Len=0 TSval=706724619 TSecr=4290874283
   21   0.006339   172.28.0.2 → 172.28.0.1   TCP 74 50174 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706724623 TSecr=0 WS=1024
   22   0.006356   172.28.0.1 → 172.28.0.2   TCP 74 80 → 50174 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290874287 TSecr=706724623 WS=1024
   23   0.006366   172.28.0.2 → 172.28.0.1   TCP 66 50174 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706724623 TSecr=4290874287
   24   0.006390   172.28.0.2 → 172.28.0.1   HTTP 219 GET /about.html HTTP/1.1 
   25   0.006392   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50174 [ACK] Seq=1 Ack=154 Win=65536 Len=0 TSval=4290874287 TSecr=706724623
   26   0.006610   172.28.0.1 → 172.28.0.2   HTTP 445 HTTP/1.1 200 OK  (text/html)
   27   0.006646   172.28.0.2 → 172.28.0.1   TCP 66 50174 → 80 [ACK] Seq=154 Ack=380 Win=64512 Len=0 TSval=706724624 TSecr=4290874288
   28   0.006676   172.28.0.2 → 172.28.0.1   TCP 66 50174 → 80 [FIN, ACK] Seq=154 Ack=380 Win=64512 Len=0 TSval=706724624 TSecr=4290874288
   29   0.006701   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50174 [FIN, ACK] Seq=380 Ack=155 Win=65536 Len=0 TSval=4290874288 TSecr=706724624
   30   0.006718   172.28.0.2 → 172.28.0.1   TCP 66 50174 → 80 [ACK] Seq=155 Ack=381 Win=64512 Len=0 TSval=706724624 TSecr=4290874288
   31   0.314226   172.28.0.2 → 172.28.0.1   TCP 74 50178 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706724931 TSecr=0 WS=1024
   32   0.314257   172.28.0.1 → 172.28.0.2   TCP 74 80 → 50178 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290874595 TSecr=706724931 WS=1024
   33   0.314277   172.28.0.2 → 172.28.0.1   TCP 66 50178 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706724931 TSecr=4290874595
   34   0.314350   172.28.0.2 → 172.28.0.1   HTTP 221 GET /contact.html HTTP/1.1 
   35   0.314359   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50178 [ACK] Seq=1 Ack=156 Win=65536 Len=0 TSval=4290874595 TSecr=706724931
   36   0.314636   172.28.0.1 → 172.28.0.2   HTTP 449 HTTP/1.1 200 OK  (text/html)
   37   0.314664   172.28.0.2 → 172.28.0.1   TCP 66 50178 → 80 [ACK] Seq=156 Ack=384 Win=64512 Len=0 TSval=706724932 TSecr=4290874596
   38   0.314738   172.28.0.2 → 172.28.0.1   TCP 66 50178 → 80 [FIN, ACK] Seq=156 Ack=384 Win=64512 Len=0 TSval=706724932 TSecr=4290874596
   39   0.314770   172.28.0.1 → 172.28.0.2   TCP 66 80 → 50178 [FIN, ACK] Seq=384 Ack=157 Win=65536 Len=0 TSval=4290874596 TSecr=706724932
   40   0.314787   172.28.0.2 → 172.28.0.1   TCP 66 50178 → 80 [ACK] Seq=157 Ack=385 Win=64512 Len=0 TSval=706724932 TSecr=4290874596
… 140 more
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
  participant B as curl (Firefox UA)
  participant W as nginx
  B->>W: page views, two missing resources
  W-->>B: 200, two 404
```

### References

- [MITRE ATT&CK T1595.003](https://attack.mitre.org/techniques/T1595/003/)
- [gobuster](https://github.com/OJ/gobuster)
- [dirb](https://dirb.sourceforge.net/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20},
  {"filter": "http.response.code == 404", "min": 2, "max": 10},
  {"filter": "tcp.port == 80", "min": 50, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 180 frames (1..300000)
- PASS 'http.request' matches 24 frame(s), expected 20..∞
- PASS 'http.response.code == 404' matches 4 frame(s), expected 2..10
- PASS 'tcp.port == 80' matches 180 frame(s), expected 50..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim benign` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh benign` |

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

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
vm^yT*�򗵀���
	�����h
�KL��%
�:�S(���F���E��h�]�3#���GFk�-
ZR��@pm]r^f�[���+�9LD� 4�
ZJ��o�!����ƀ7��>|rG��Zt~r
��a�GT�!b��,W�e��~�b3�/I�?���e�-����.`�<
Y���;$���3Ut��s���N�HyXe�^��B RK�	Y�$kk�J61}݊�� �S���x�
���߯�֐��LגcN��pT�<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx</center>
</body>
</html>
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091223.sg2_web_dirscan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
