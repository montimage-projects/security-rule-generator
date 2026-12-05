# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:43:09Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Firefox-UA page views with two 404s; rules 1091221/1091222 stay silent.

| | |
|---|---|
| Mission | nmap vulnerability scan (-sV --script vuln) of an nginx web server (attack) vs browser-like page views (benign), for Snort 3 rules |
| Standards | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| Lab | `1091221.sg2_nmap_vuln` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:43:08Z |
| Frames | 180 (ether, pcap) |
| Duration | 5.002036 seconds (first packet 2026-12-05 20:42:58.188725 UTC) |
| Size | 30912 bytes |
| SHA-256 | `bac7061015200d26681fa9a5790517219b38bee693217ee7a413d7091bec16ad` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.27.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "106 frames" --> n1
  n1 -- "74 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `6e:99:6a:01:35:1d` | `generator` (`snortg2/kali-tools:20261205`) | 106 | 74 | Docker, while the lab ran |
| Server | `172.27.0.1` | `86:22:4d:5e:a0:41` | `victim` (`snortg2/kali-tools:20261205`) | 74 | 106 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning (attack.mitre.org/techniques/T1595/002/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1595.002 + nmap book "NSE script categories: vuln" → nmap 7.99 -sV --script vuln -p 80

## What it contains

- **Protocol:** HTTP over TCP 80
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** nmap NSE vulnerability scanning (T1595.002) against HTTP; nginx
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 180 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 33054 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [8] 0.001 s HTTP GET /css/site.css HTTP/1.1
  p1-->>p0: [9] 0.001 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [10] 0.001 s HTTP GET /js/app.js HTTP/1.1
  p1-->>p0: [11] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [12] 0.001 s HTTP GET /images/logo.png HTTP/1.1
  p1-->>p0: [13] 0.001 s TCP HTTP/1.1 200 OK
  p1-->>p0: [14] 0.001 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [16] 0.001 s HTTP GET /favicon.ico HTTP/1.1
  p1-->>p0: [17] 0.001 s HTTP HTTP/1.1 404 Not Found  (text/html)
  p0->>p1: [21] 0.006 s TCP 33068 → 80 [SYN]
  p0->>p1: [24] 0.006 s HTTP GET /about.html HTTP/1.1
  p1-->>p0: [26] 0.007 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [31] 0.313 s TCP 33072 → 80 [SYN]
  p0->>p1: [34] 0.313 s HTTP GET /contact.html HTTP/1.1
  p1-->>p0: [36] 0.313 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [41] 0.622 s TCP 33074 → 80 [SYN]
  p0->>p1: [44] 0.622 s HTTP GET /products/ HTTP/1.1
  p1-->>p0: [46] 0.622 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [51] 0.930 s TCP 33086 → 80 [SYN]
  p0->>p1: [54] 0.930 s HTTP GET /products/item1.html HTTP/1.1
  p1-->>p0: [56] 0.931 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 1.236 s TCP 33092 → 80 [SYN]
  p0->>p1: [64] 1.236 s HTTP GET /products/item2.html HTTP/1.1
  p1-->>p0: [66] 1.237 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [71] 1.543 s TCP 33104 → 80 [SYN]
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
172.27.0.2           <-> 172.27.0.1                74 16 kB         106 11 kB         180 28 kB         0.000000000         5.0020
```

Packets (first 40 of 180) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 33054 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199686616 TSecr=0 WS=1024
    2   0.000026   172.27.0.1 → 172.27.0.2   TCP 74 80 → 33054 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272035628 TSecr=3199686616 WS=1024
    3   0.000044   172.27.0.2 → 172.27.0.1   TCP 66 33054 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199686616 TSecr=1272035628
    4   0.000104   172.27.0.2 → 172.27.0.1   HTTP 233 GET / HTTP/1.1 
    5   0.000112   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33054 [ACK] Seq=1 Ack=168 Win=65536 Len=0 TSval=1272035628 TSecr=3199686616
    6   0.000345   172.27.0.1 → 172.27.0.2   HTTP 445 HTTP/1.1 200 OK  (text/html)
    7   0.000395   172.27.0.2 → 172.27.0.1   TCP 66 33054 → 80 [ACK] Seq=168 Ack=380 Win=64512 Len=0 TSval=3199686616 TSecr=1272035628
    8   0.000619   172.27.0.2 → 172.27.0.1   HTTP 245 GET /css/site.css HTTP/1.1 
    9   0.000724   172.27.0.1 → 172.27.0.2   HTTP 323 HTTP/1.1 200 OK  (text/css)
   10   0.000869   172.27.0.2 → 172.27.0.1   HTTP 242 GET /js/app.js HTTP/1.1 
   11   0.000975   172.27.0.1 → 172.27.0.2   HTTP 322 HTTP/1.1 200 OK  (application/javascript)
   12   0.001085   172.27.0.2 → 172.27.0.1   HTTP 248 GET /images/logo.png HTTP/1.1 
   13   0.001168   172.27.0.1 → 172.27.0.2   TCP 1514 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   14   0.001205   172.27.0.1 → 172.27.0.2   HTTP 898 HTTP/1.1 200 OK  (image/png)
   15   0.001214   172.27.0.2 → 172.27.0.1   TCP 66 33054 → 80 [ACK] Seq=705 Ack=3173 Win=70656 Len=0 TSval=3199686617 TSecr=1272035629
   16   0.001271   172.27.0.2 → 172.27.0.1   HTTP 244 GET /favicon.ico HTTP/1.1 
   17   0.001348   172.27.0.1 → 172.27.0.2   HTTP 360 HTTP/1.1 404 Not Found  (text/html)
   18   0.001382   172.27.0.2 → 172.27.0.1   TCP 66 33054 → 80 [FIN, ACK] Seq=883 Ack=3467 Win=73728 Len=0 TSval=3199686617 TSecr=1272035629
   19   0.001424   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33054 [FIN, ACK] Seq=3467 Ack=884 Win=65536 Len=0 TSval=1272035629 TSecr=3199686617
   20   0.001446   172.27.0.2 → 172.27.0.1   TCP 66 33054 → 80 [ACK] Seq=884 Ack=3468 Win=73728 Len=0 TSval=3199686617 TSecr=1272035629
   21   0.006262   172.27.0.2 → 172.27.0.1   TCP 74 33068 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199686622 TSecr=0 WS=1024
   22   0.006280   172.27.0.1 → 172.27.0.2   TCP 74 80 → 33068 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272035634 TSecr=3199686622 WS=1024
   23   0.006291   172.27.0.2 → 172.27.0.1   TCP 66 33068 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199686622 TSecr=1272035634
   24   0.006319   172.27.0.2 → 172.27.0.1   HTTP 219 GET /about.html HTTP/1.1 
   25   0.006323   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33068 [ACK] Seq=1 Ack=154 Win=65536 Len=0 TSval=1272035634 TSecr=3199686622
   26   0.006551   172.27.0.1 → 172.27.0.2   HTTP 445 HTTP/1.1 200 OK  (text/html)
   27   0.006600   172.27.0.2 → 172.27.0.1   TCP 66 33068 → 80 [ACK] Seq=154 Ack=380 Win=64512 Len=0 TSval=3199686622 TSecr=1272035634
   28   0.006703   172.27.0.2 → 172.27.0.1   TCP 66 33068 → 80 [FIN, ACK] Seq=154 Ack=380 Win=64512 Len=0 TSval=3199686622 TSecr=1272035634
   29   0.006736   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33068 [FIN, ACK] Seq=380 Ack=155 Win=65536 Len=0 TSval=1272035634 TSecr=3199686622
   30   0.006757   172.27.0.2 → 172.27.0.1   TCP 66 33068 → 80 [ACK] Seq=155 Ack=381 Win=64512 Len=0 TSval=3199686622 TSecr=1272035634
   31   0.312629   172.27.0.2 → 172.27.0.1   TCP 74 33072 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199686928 TSecr=0 WS=1024
   32   0.312646   172.27.0.1 → 172.27.0.2   TCP 74 80 → 33072 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272035940 TSecr=3199686928 WS=1024
   33   0.312656   172.27.0.2 → 172.27.0.1   TCP 66 33072 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199686928 TSecr=1272035940
   34   0.312685   172.27.0.2 → 172.27.0.1   HTTP 221 GET /contact.html HTTP/1.1 
   35   0.312690   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33072 [ACK] Seq=1 Ack=156 Win=65536 Len=0 TSval=1272035940 TSecr=3199686928
   36   0.312831   172.27.0.1 → 172.27.0.2   HTTP 449 HTTP/1.1 200 OK  (text/html)
   37   0.312849   172.27.0.2 → 172.27.0.1   TCP 66 33072 → 80 [ACK] Seq=156 Ack=384 Win=64512 Len=0 TSval=3199686929 TSecr=1272035941
   38   0.313005   172.27.0.2 → 172.27.0.1   TCP 66 33072 → 80 [FIN, ACK] Seq=156 Ack=384 Win=64512 Len=0 TSval=3199686929 TSecr=1272035941
   39   0.314813   172.27.0.1 → 172.27.0.2   TCP 66 80 → 33072 [FIN, ACK] Seq=384 Ack=157 Win=65536 Len=0 TSval=1272035943 TSecr=3199686929
   40   0.314825   172.27.0.2 → 172.27.0.1   TCP 66 33072 → 80 [ACK] Seq=157 Ack=385 Win=64512 Len=0 TSval=3199686931 TSecr=1272035943
… 140 more
```

</details>

## Mechanism: nmap NSE vulnerability scan (T1595.002)

**Who is who:** `generator` = scanner (nmap 7.99, Kali package), `victim` = web server (nginx 1.30 on TCP 80). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant N as nmap (NSE)
  participant W as nginx :80
  N->>W: -sV service probes (GET / HTTP/1.0, OPTIONS, ...)
  N->>W: NSE vuln scripts: HTTP requests, User-Agent "Mozilla/5.0 (compatible; Nmap Scripting Engine; ...)"
  N->>W: GET /nmaplowercheck<epoch> (404 fingerprinting, http-* scripts)
  W-->>N: 200/301/404 responses
```

NSE's http library sends a fixed default User-Agent unless the user overrides `http.useragent`; several http-* scripts first request `/nmaplowercheck<time>` to learn the server's 404 behaviour.

### In this trace

```mermaid
sequenceDiagram
  participant B as curl (Firefox UA)
  participant W as nginx
  B->>W: 2 rounds of page views (incl. favicon.ico and a missing page)
  W-->>B: 200, two 404
```

### References

- [MITRE ATT&CK T1595.002](https://attack.mitre.org/techniques/T1595/002/)
- [Nmap NSE usage and categories](https://nmap.org/book/nse-usage.html)
- [ET Open 2009358 ET SCAN Nmap Scripting Engine User-Agent Detected](https://rules.emergingthreats.net/open/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 20, "claim": "browser-like page views"},
  {"filter": "http.response.code == 404", "min": 2, "claim": "two missing resources (favicon, missing page)"},
  {"filter": "http.user_agent contains \"Nmap\"", "max": 0},
  {"filter": "tcp.port == 80", "min": 50, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 180 frames (1..200000)
- PASS 'http.request' matches 24 frame(s), expected 20..∞ [claim: browser-like page views]
- PASS 'http.response.code == 404' matches 4 frame(s), expected 2..∞ [claim: two missing resources (favicon, missing page)]
- PASS 'http.user_agent contains "Nmap"' matches 0 frame(s), expected 0..0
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
  s5["verify against expect.json: 6 checks, PASS"]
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
| [`docker-compose.yml`](../docker-compose.yml) | `202e36fc3876fc05…` | same |
| [`gen.sh`](../gen.sh) | `e6e9803298214393…` | same |
| [`victim.sh`](../victim.sh) | `dbee84d05b93a37c…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
��0\�#����7�@B�~t��L'{##�>�
_�|�0g�PT���n���q@��b(�Zj��@q����	񢓽��S-�X7(x*�{]cΈ{��9-�[��Uk�/�
��Ӿ�h�PҺ �Gj���jd�9 K8�q������IU+P}�Sku��U`�n�Ў�OV�Z���
�b��b~�M��R�i��Fmn�N�~�[�����/��k>KZ�\��+��`
夈5�%@ �h7�<���N������ٷ�;z��h�K�����'����:����)�t
�
Ŝ	��H�^�T������
K�+�w�4�I�=�U�|�b��d'Ys~�
^$8TV�^�[��6lq�+G.�וY���r���W�BϮF��s��;��<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx</center>
</body>
</html>
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091221.sg2_nmap_vuln`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
