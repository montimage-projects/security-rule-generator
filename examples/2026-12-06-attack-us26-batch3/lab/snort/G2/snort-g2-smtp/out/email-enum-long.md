# email-enum-long.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:42:59Z; regenerate with: cyberlab doc <lab> email-enum-long.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | smtp-delivery |
| Standards | [T1534](https://attack.mitre.org/techniques/T1534/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1589.002](https://attack.mitre.org/techniques/T1589/002/), [T1667](https://attack.mitre.org/techniques/T1667/) |
| Lab | `snort-g2-smtp` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:42:55Z |
| Frames | 315 (ether, pcap) |
| Duration | 8.778935 seconds (first packet 2026-12-06 08:42:41.888586 UTC) |
| Size | 31818 bytes |
| SHA-256 | `9200312f58fb499c721517137f9db390d35dc8dea9d1b35319badc78c395f7b4` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `203.0.113.235`** (lab service `generator`, built from `client-image/`) talks to **Server `203.0.113.234`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>203.0.113.235<br/>service generator<br/>built from client-image/"]
    n1["Server<br/>203.0.113.234<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "202 frames" --> n1
  n1 -- "113 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.235` | `ce:63:42:15:58:e6` | `generator` (built from `client-image/`) | 202 | 113 | Docker, while the lab ran |
| Server | `203.0.113.234` | `e6:dd:b8:e1:d4:1d` | `victim` (built from `victim-image/`) | 113 | 202 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `203.0.113.234` (`victim`), `203.0.113.235` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces, as `mechanism.md` cites them: the brief has no `Standards:` line.

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1534](https://attack.mitre.org/techniques/T1534/) | — |
| ATT&CK technique | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | — |
| ATT&CK technique | [T1589.002](https://attack.mitre.org/techniques/T1589/002/) | — |
| ATT&CK technique | [T1667](https://attack.mitre.org/techniques/T1667/) | — |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

## What it contains


### Exchange

30 of 315 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.235
  participant p1 as Server<br/>203.0.113.234
  p0->>p1: [1] 0.000 s TCP 35012 → 25 [SYN]
  p1-->>p0: [4] 0.001 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [6] 0.051 s SMTP C: EHLO verifier.recon.test
  p1-->>p0: [8] 0.051 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124; …
  p0->>p1: [10] 0.101 s SMTP C: MAIL FROM:#lt;probe@recon.test#gt;
  p1-->>p0: [11] 0.108 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [13] 0.151 s SMTP C: RCPT TO:#lt;alice@lab.test#gt;
  p1-->>p0: [14] 0.162 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [16] 0.202 s SMTP C: RSET
  p1-->>p0: [17] 0.202 s SMTP S: 250 2.0.0 Ok
  p0->>p1: [19] 0.252 s SMTP C: MAIL FROM:#lt;probe@recon.test#gt;
  p1-->>p0: [20] 0.253 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [22] 0.303 s SMTP C: RCPT TO:#lt;bob@lab.test#gt;
  p1-->>p0: [23] 0.304 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [25] 0.353 s SMTP C: RSET
  p1-->>p0: [26] 0.353 s SMTP S: 250 2.0.0 Ok
  p0->>p1: [28] 0.403 s SMTP C: MAIL FROM:#lt;probe@recon.test#gt;
  p1-->>p0: [29] 0.404 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [31] 0.454 s SMTP C: RCPT TO:#lt;hr@lab.test#gt;
  p1-->>p0: [32] 0.455 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [34] 0.504 s SMTP C: RSET
  p1-->>p0: [35] 0.504 s SMTP S: 250 2.0.0 Ok
  p0->>p1: [37] 0.554 s SMTP C: MAIL FROM:#lt;probe@recon.test#gt;
  p1-->>p0: [38] 0.554 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [40] 0.604 s SMTP C: RCPT TO:#lt;admin@lab.test#gt;
  p1-->>p0: [41] 0.606 s SMTP S: 550 5.1.1 #lt;admin@lab.test#gt;: Recipient address re…
  p0->>p1: [43] 0.655 s SMTP C: RSET
  p1-->>p0: [44] 0.655 s SMTP S: 250 2.0.0 Ok
  p0->>p1: [46] 0.705 s SMTP C: MAIL FROM:#lt;probe@recon.test#gt;
  p1-->>p0: [47] 0.705 s SMTP S: 250 2.1.0 Ok
  Note over p0,p1: 285 more frame(s) not drawn, 117 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5"]
  y-axis "frames"
  bar [33, 30, 29, 37, 29, 30, 15, 0, 3, 0, 25, 30, 29, 18, 0, 3, 0, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMTP" : 195
  "TCP" : 120
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:315 bytes:26754
  ip                                     frames:315 bytes:26754
    tcp                                  frames:315 bytes:26754
      smtp                               frames:195 bytes:18786
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.235        <-> 203.0.113.234            113 11 kB         202 15 kB         315 26 kB         0.000000000         8.7789
```

Packets (first 40 of 315) (`tshark -n -r email-enum-long.pcap`):

```text
    1   0.000000 203.0.113.235 → 203.0.113.234 TCP 74 35012 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2238146888 TSecr=0 WS=1024
    2   0.000079 203.0.113.234 → 203.0.113.235 TCP 74 25 → 35012 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=558525750 TSecr=2238146888 WS=1024
    3   0.000140 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2238146889 TSecr=558525750
    4   0.000760 203.0.113.234 → 203.0.113.235 SMTP 99 S: 220 mail.lab.test ESMTP Postfix
    5   0.000787 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=1 Ack=34 Win=64512 Len=0 TSval=2238146889 TSecr=558525750
    6   0.050639 203.0.113.235 → 203.0.113.234 SMTP 92 C: EHLO verifier.recon.test
    7   0.050706 203.0.113.234 → 203.0.113.235 TCP 66 25 → 35012 [ACK] Seq=34 Ack=27 Win=65536 Len=0 TSval=558525800 TSecr=2238146939
    8   0.050850 203.0.113.234 → 203.0.113.235 SMTP 230 S: 250-mail.lab.test | PIPELINING | SIZE 10240000 | VRFY | ETRN | STARTTLS | ENHANCEDSTATUSCODES | 8BITMIME | DSN | SMTPUTF8 | CHUNKING
    9   0.050917 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=27 Ack=198 Win=64512 Len=0 TSval=2238146939 TSecr=558525800
   10   0.101016 203.0.113.235 → 203.0.113.234 SMTP 96 C: MAIL FROM:<probe@recon.test>
   11   0.108171 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   12   0.108230 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=57 Ack=212 Win=64512 Len=0 TSval=2238146997 TSecr=558525858
   13   0.151300 203.0.113.235 → 203.0.113.234 SMTP 92 C: RCPT TO:<alice@lab.test>
   14   0.161825 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.5 Ok
   15   0.161931 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=83 Ack=226 Win=64512 Len=0 TSval=2238147050 TSecr=558525911
   16   0.201683 203.0.113.235 → 203.0.113.234 SMTP 72 C: RSET
   17   0.201816 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.0.0 Ok
   18   0.201890 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=89 Ack=240 Win=64512 Len=0 TSval=2238147090 TSecr=558525951
   19   0.252224 203.0.113.235 → 203.0.113.234 SMTP 96 C: MAIL FROM:<probe@recon.test>
   20   0.252574 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   21   0.252632 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=119 Ack=254 Win=64512 Len=0 TSval=2238147141 TSecr=558526002
   22   0.302525 203.0.113.235 → 203.0.113.234 SMTP 90 C: RCPT TO:<bob@lab.test>
   23   0.304369 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.5 Ok
   24   0.304402 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=143 Ack=268 Win=64512 Len=0 TSval=2238147193 TSecr=558526054
   25   0.353180 203.0.113.235 → 203.0.113.234 SMTP 72 C: RSET
   26   0.353499 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.0.0 Ok
   27   0.353595 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=149 Ack=282 Win=64512 Len=0 TSval=2238147242 TSecr=558526103
   28   0.403469 203.0.113.235 → 203.0.113.234 SMTP 96 C: MAIL FROM:<probe@recon.test>
   29   0.403649 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   30   0.403698 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=179 Ack=296 Win=64512 Len=0 TSval=2238147292 TSecr=558526153
   31   0.453766 203.0.113.235 → 203.0.113.234 SMTP 89 C: RCPT TO:<hr@lab.test>
   32   0.455019 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.5 Ok
   33   0.455061 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=202 Ack=310 Win=64512 Len=0 TSval=2238147344 TSecr=558526205
   34   0.504031 203.0.113.235 → 203.0.113.234 SMTP 72 C: RSET
   35   0.504175 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.0.0 Ok
   36   0.504217 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=208 Ack=324 Win=64512 Len=0 TSval=2238147393 TSecr=558526254
   37   0.554214 203.0.113.235 → 203.0.113.234 SMTP 96 C: MAIL FROM:<probe@recon.test>
   38   0.554434 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   39   0.554485 203.0.113.235 → 203.0.113.234 TCP 66 35012 → 25 [ACK] Seq=238 Ack=338 Win=64512 Len=0 TSval=2238147443 TSecr=558526304
   40   0.604415 203.0.113.235 → 203.0.113.234 SMTP 92 C: RCPT TO:<admin@lab.test>
… 275 more
```

</details>

## Mechanism: smtp-delivery

### In this trace

_`mechanism.md` has no `## email-enum-long.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- T1534 Internal Spearphishing — https://attack.mitre.org/techniques/T1534/
- T1566.001 Spearphishing Attachment — https://attack.mitre.org/techniques/T1566/001/
- T1589.002 Email Addresses — https://attack.mitre.org/techniques/T1589/002/
- T1667 Email Bombing — https://attack.mitre.org/techniques/T1667/
- swaks — https://github.com/jetmore/swaks

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smtp.req.command == \"RCPT\"", "min": 30, "claim": "30 recipient probes"},
  {"filter": "smtp.response.code == 550", "min": 20, "claim": "many unknown recipients"},
  {"filter": "smtp.req.command == \"DATA\"", "max": 0, "claim": "no message body"},
  {"filter": "smtp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 315 frames (1..10000)
- PASS 'smtp.req.command == "RCPT"' matches 30 frame(s), expected 30..∞ [claim: 30 recipient probes]
- PASS 'smtp.response.code == 550' matches 25 frame(s), expected 20..∞ [claim: many unknown recipients]
- PASS 'smtp.req.command == "DATA"' matches 0 frame(s), expected 0..0 [claim: no message body]
- PASS 'smtp' matches 195 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode email-enum-long"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/email-enum-long.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/email-enum-long.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> email-enum-long`
- **Environment:** `MODE=email-enum-long`, `PCAP=email-enum-long`, `CYBERLAB_TIMEOUT=180`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/email-enum-long.pcap tcp port 25` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim email-enum-long` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| generator | `client-image/Dockerfile` | — | `—` | — | https://github.com/jetmore/swaks |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-attack-us26-b3-snort-g2-smtp-generator:latest` | `sha256:0ff876d3d6b9` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-snort-g2-smtp-victim:latest` | `sha256:44a9e798ec94` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `a631fdb9c213a996…` | same |
| [`client-image/Dockerfile`](../client-image/Dockerfile) | `cffc80a1bce067ed…` | same |
| [`client-image/run.sh`](../client-image/run.sh) | `e0dabdaeeb50bf5d…` | same |
| [`client-image/smtp_enum.py`](../client-image/smtp_enum.py) | `62bf2d338f5a19fa…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `8fa112f43fa7e473…` | same |
| [`victim-image/entrypoint.sh`](../victim-image/entrypoint.sh) | `10f721b8bcd0f0d2…` | same |

Generator output (last 15 lines of [`email-enum-long.generator.log`](email-enum-long.generator.log)):

```text
250-8BITMIME
250-DSN
250-SMTPUTF8
250 CHUNKING
user11: 550 5.1.1 <user11@lab.test>: Recipient address rejected: User unknown in local recipient table
user12: 550 5.1.1 <user12@lab.test>: Recipient address rejected: User unknown in local recipient table
user13: 550 5.1.1 <user13@lab.test>: Recipient address rejected: User unknown in local recipient table
user14: 550 5.1.1 <user14@lab.test>: Recipient address rejected: User unknown in local recipient table
user15: 550 5.1.1 <user15@lab.test>: Recipient address rejected: User unknown in local recipient table
user16: 550 5.1.1 <user16@lab.test>: Recipient address rejected: User unknown in local recipient table
user17: 550 5.1.1 <user17@lab.test>: Recipient address rejected: User unknown in local recipient table
user18: 550 5.1.1 <user18@lab.test>: Recipient address rejected: User unknown in local recipient table
user19: 550 5.1.1 <user19@lab.test>: Recipient address rejected: User unknown in local recipient table
user20: 550 5.1.1 <user20@lab.test>: Recipient address rejected: User unknown in local recipient table
enum: 5 valid, 25 invalid
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`snort-g2-smtp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> email-enum-long` with the copy as `<lab-dir>`. It regenerates `out/email-enum-long.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
