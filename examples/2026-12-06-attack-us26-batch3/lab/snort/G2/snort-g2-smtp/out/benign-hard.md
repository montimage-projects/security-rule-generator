# benign-hard.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:42:59Z; regenerate with: cyberlab doc <lab> benign-hard.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | smtp-delivery |
| Standards | [T1534](https://attack.mitre.org/techniques/T1534/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1589.002](https://attack.mitre.org/techniques/T1589/002/), [T1667](https://attack.mitre.org/techniques/T1667/) |
| Lab | `snort-g2-smtp` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:42:31Z |
| Frames | 143 (ether, pcap) |
| Duration | 0.273953 seconds (first packet 2026-12-06 08:42:26.643188 UTC) |
| Size | 17111 bytes |
| SHA-256 | `b626406e82d543b7720157ef0d68f80930e05998bf6c76f4886afa3d89e9321f` |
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
  n1 -- "75 frames" --> n0
  n0 -- "68 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `203.0.113.235` | `56:0e:0a:89:ce:f7` | `generator` (built from `client-image/`) | 68 | 75 | Docker, while the lab ran |
| Server | `203.0.113.234` | `1e:08:21:9a:c4:be` | `victim` (built from `victim-image/`) | 75 | 68 | Docker, while the lab ran |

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

30 of 143 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>203.0.113.235
  participant p1 as Server<br/>203.0.113.234
  p0->>p1: [1] 0.000 s TCP 42314 → 25 [SYN]
  p1-->>p0: [4] 0.000 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [6] 0.001 s SMTP C: EHLO ws-alice.lab.test
  p1-->>p0: [8] 0.001 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124; …
  p0->>p1: [9] 0.001 s SMTP C: MAIL FROM:#lt;alice@lab.test#gt;
  p1-->>p0: [10] 0.007 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [11] 0.007 s SMTP C: RCPT TO:#lt;bob@lab.test#gt;
  p1-->>p0: [12] 0.025 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [13] 0.026 s SMTP C: DATA
  p1-->>p0: [14] 0.026 s SMTP S: 354 End data with #lt;CR#gt;#lt;LF#gt;.#lt;CR#gt;#lt;LF#gt;
  p0->>p1: [15] 0.026 s SMTP/IMF from: alice@lab.test, subject: Q3 report and wi…
  p1-->>p0: [16] 0.029 s SMTP S: 250 2.0.0 Ok: queued as A32256041DF6
  p0->>p1: [17] 0.029 s SMTP C: QUIT
  p1-->>p0: [18] 0.029 s SMTP S: 221 2.0.0 Bye
  p0->>p1: [22] 0.060 s TCP 42328 → 25 [SYN]
  p1-->>p0: [25] 0.061 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [27] 0.061 s SMTP C: EHLO ws-alice.lab.test
  p1-->>p0: [29] 0.061 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124;…
  p0->>p1: [30] 0.061 s SMTP C: MAIL FROM:#lt;alice@lab.test#gt;
  p1-->>p0: [31] 0.061 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [32] 0.061 s SMTP C: RCPT TO:#lt;bbo@lab.test#gt;
  p1-->>p0: [33] 0.062 s SMTP S: 550 5.1.1 #lt;bbo@lab.test#gt;: Recipient address reje…
  p0->>p1: [34] 0.062 s SMTP C: QUIT
  p1-->>p0: [35] 0.062 s SMTP S: 221 2.0.0 Bye
  p0->>p1: [39] 0.109 s TCP 42338 → 25 [SYN]
  p1-->>p0: [42] 0.109 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [44] 0.110 s SMTP C: EHLO ws-hr.lab.test
  p1-->>p0: [46] 0.110 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124;…
  p0->>p1: [47] 0.110 s SMTP C: MAIL FROM:#lt;hr@lab.test#gt;
  p1-->>p0: [48] 0.110 s SMTP S: 250 2.1.0 Ok
  Note over p0,p1: 113 more frame(s) not drawn, 49 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.01 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.01", "0.02", "0.03", "0.04", "0.05", "0.06", "0.07", "0.08", "0.09", "0.1", "0.11", "0.12", "0.13", "0.14", "0.15", "0.16", "0.17", "0.18", "0.19", "0.2", "0.21", "0.22", "0.23", "0.24", "0.25", "0.26", "0.27"]
  y-axis "frames"
  bar [11, 0, 10, 0, 0, 0, 17, 0, 0, 0, 9, 12, 0, 0, 21, 0, 0, 3, 18, 0, 0, 15, 6, 0, 0, 0, 15, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMTP" : 81
  "TCP" : 56
  "SMTP/IMF" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:143 bytes:14799
  ip                                     frames:143 bytes:14799
    tcp                                  frames:143 bytes:14799
      smtp                               frames:87 bytes:10991
        imf                              frames:6 bytes:2856
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
203.0.113.235        <-> 203.0.113.234             75 7215 bytes      68 7584 bytes     143 14 kB         0.000000000         0.2740
```

Packets (first 40 of 143) (`tshark -n -r benign-hard.pcap`):

```text
    1   0.000000 203.0.113.235 → 203.0.113.234 TCP 74 42314 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2238131643 TSecr=0 WS=1024
    2   0.000050 203.0.113.234 → 203.0.113.235 TCP 74 25 → 42314 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=558510504 TSecr=2238131643 WS=1024
    3   0.000061 203.0.113.235 → 203.0.113.234 TCP 66 42314 → 25 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2238131643 TSecr=558510504
    4   0.000498 203.0.113.234 → 203.0.113.235 SMTP 99 S: 220 mail.lab.test ESMTP Postfix
    5   0.000534 203.0.113.235 → 203.0.113.234 TCP 66 42314 → 25 [ACK] Seq=1 Ack=34 Win=64512 Len=0 TSval=2238131644 TSecr=558510505
    6   0.000868 203.0.113.235 → 203.0.113.234 SMTP 90 C: EHLO ws-alice.lab.test
    7   0.000875 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42314 [ACK] Seq=34 Ack=25 Win=65536 Len=0 TSval=558510505 TSecr=2238131644
    8   0.000958 203.0.113.234 → 203.0.113.235 SMTP 230 S: 250-mail.lab.test | PIPELINING | SIZE 10240000 | VRFY | ETRN | STARTTLS | ENHANCEDSTATUSCODES | 8BITMIME | DSN | SMTPUTF8 | CHUNKING
    9   0.001092 203.0.113.235 → 203.0.113.234 SMTP 94 C: MAIL FROM:<alice@lab.test>
   10   0.006628 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   11   0.006698 203.0.113.235 → 203.0.113.234 SMTP 90 C: RCPT TO:<bob@lab.test>
   12   0.025329 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.5 Ok
   13   0.025547 203.0.113.235 → 203.0.113.234 SMTP 72 C: DATA
   14   0.025597 203.0.113.234 → 203.0.113.235 SMTP 103 S: 354 End data with <CR><LF>.<CR><LF>
   15   0.025650 203.0.113.235 → 203.0.113.234 SMTP/IMF 1211 from: alice@lab.test, subject: Q3 report and wiki login,  (text/plain) (application/vnd.openxmlformats-officedocument.wordprocessingml.docu …
   16   0.028531 203.0.113.234 → 203.0.113.235 SMTP 104 S: 250 2.0.0 Ok: queued as A32256041DF6
   17   0.028632 203.0.113.235 → 203.0.113.234 SMTP 72 C: QUIT
   18   0.028735 203.0.113.234 → 203.0.113.235 SMTP 81 S: 221 2.0.0 Bye
   19   0.028774 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42314 [FIN, ACK] Seq=316 Ack=1234 Win=68608 Len=0 TSval=558510533 TSecr=2238131672
   20   0.028814 203.0.113.235 → 203.0.113.234 TCP 66 42314 → 25 [FIN, ACK] Seq=1234 Ack=317 Win=64512 Len=0 TSval=2238131672 TSecr=558510533
   21   0.028821 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42314 [ACK] Seq=317 Ack=1235 Win=68608 Len=0 TSval=558510533 TSecr=2238131672
   22   0.060184 203.0.113.235 → 203.0.113.234 TCP 74 42328 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2238131703 TSecr=0 WS=1024
   23   0.060205 203.0.113.234 → 203.0.113.235 TCP 74 25 → 42328 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=558510564 TSecr=2238131703 WS=1024
   24   0.060227 203.0.113.235 → 203.0.113.234 TCP 66 42328 → 25 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2238131703 TSecr=558510564
   25   0.060671 203.0.113.234 → 203.0.113.235 SMTP 99 S: 220 mail.lab.test ESMTP Postfix
   26   0.060725 203.0.113.235 → 203.0.113.234 TCP 66 42328 → 25 [ACK] Seq=1 Ack=34 Win=64512 Len=0 TSval=2238131704 TSecr=558510565
   27   0.061019 203.0.113.235 → 203.0.113.234 SMTP 90 C: EHLO ws-alice.lab.test
   28   0.061025 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42328 [ACK] Seq=34 Ack=25 Win=65536 Len=0 TSval=558510565 TSecr=2238131704
   29   0.061062 203.0.113.234 → 203.0.113.235 SMTP 230 S: 250-mail.lab.test | PIPELINING | SIZE 10240000 | VRFY | ETRN | STARTTLS | ENHANCEDSTATUSCODES | 8BITMIME | DSN | SMTPUTF8 | CHUNKING
   30   0.061134 203.0.113.235 → 203.0.113.234 SMTP 94 C: MAIL FROM:<alice@lab.test>
   31   0.061182 203.0.113.234 → 203.0.113.235 SMTP 80 S: 250 2.1.0 Ok
   32   0.061213 203.0.113.235 → 203.0.113.234 SMTP 90 C: RCPT TO:<bbo@lab.test>
   33   0.061932 203.0.113.234 → 203.0.113.235 SMTP 159 S: 550 5.1.1 <bbo@lab.test>: Recipient address rejected: User unknown in local recipient table
   34   0.061976 203.0.113.235 → 203.0.113.234 SMTP 72 C: QUIT
   35   0.062025 203.0.113.234 → 203.0.113.235 SMTP 81 S: 221 2.0.0 Bye
   36   0.062048 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42328 [FIN, ACK] Seq=320 Ack=83 Win=65536 Len=0 TSval=558510566 TSecr=2238131705
   37   0.062063 203.0.113.235 → 203.0.113.234 TCP 66 42328 → 25 [FIN, ACK] Seq=83 Ack=321 Win=64512 Len=0 TSval=2238131705 TSecr=558510566
   38   0.062067 203.0.113.234 → 203.0.113.235 TCP 66 25 → 42328 [ACK] Seq=321 Ack=84 Win=65536 Len=0 TSval=558510566 TSecr=2238131705
   39   0.108609 203.0.113.235 → 203.0.113.234 TCP 74 42338 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2238131752 TSecr=0 WS=1024
   40   0.108697 203.0.113.234 → 203.0.113.235 TCP 74 25 → 42338 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=558510613 TSecr=2238131752 WS=1024
… 103 more
```

</details>

## Mechanism: smtp-delivery

### In this trace

_`mechanism.md` has no `## benign-hard.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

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
  {"filter": "smtp.req.command == \"DATA\"", "min": 6, "claim": "six ordinary messages (1 with link+attachments, 5 reminders)"},
  {"filter": "smtp.response.code == 550", "min": 1, "max": 1, "claim": "exactly one mistyped recipient rejected"},
  {"filter": "smtp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 143 frames (1..10000)
- PASS 'smtp.req.command == "DATA"' matches 6 frame(s), expected 6..∞ [claim: six ordinary messages (1 with link+attachments, 5 reminders)]
- PASS 'smtp.response.code == 550' matches 1 frame(s), expected 1..1 [claim: exactly one mistyped recipient rejected]
- PASS 'smtp' matches 87 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-hard"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-hard.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign-hard.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> benign-hard`
- **Environment:** `MODE=benign-hard`, `PCAP=benign-hard`, `CYBERLAB_TIMEOUT=180`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-hard.pcap tcp port 25` (network of `service:victim`) |
| generator | built from `client-image/Dockerfile` | `victim benign-hard` |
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

Generator output (last 15 lines of [`benign-hard.generator.log`](benign-hard.generator.log)):

```text
<-  250-VRFY
<-  250-ETRN
<-  250-STARTTLS
<-  250-ENHANCEDSTATUSCODES
<-  250-8BITMIME
<-  250-DSN
<-  250-SMTPUTF8
<-  250 CHUNKING
 -> MAIL FROM:<alice@lab.test>
<-  250 2.1.0 Ok
 -> RCPT TO:<bbo@lab.test>
<** 550 5.1.1 <bbo@lab.test>: Recipient address rejected: User unknown in local recipient table
 -> QUIT
<-  221 2.0.0 Bye
=== Connection closed with remote host.
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`snort-g2-smtp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-hard` with the copy as `<lab-dir>`. It regenerates `out/benign-hard.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
