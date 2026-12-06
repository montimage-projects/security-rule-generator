# benign-lookalike.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-06T08:42:33Z; regenerate with: cyberlab doc <lab> benign-lookalike.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | — |
| Lab | `smtp-benign2` |
| Origin | **lab capture** |
| Created | 2026-12-06T08:42:30Z |
| Frames | 172 (ether, pcap) |
| Duration | 0.325019 seconds (first packet 2026-12-06 08:42:25.257830 UTC) |
| Size | 21074 bytes |
| SHA-256 | `a2bf507e7c8e4572f1d9d070296adfb624332a2d5431d4539423f3435e6295c1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.235`** (lab service `generator`, `cyberlab-attack-us26-b3-g2-smtp-generator:latest`) talks to **Server `198.51.100.234`** (lab service `victim`, `cyberlab-attack-us26-b3-g2-smtp-victim:latest`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.235<br/>service generator<br/>cyberlab-attack-us26-b3-g2-smtp-generator:latest"]
    n1["Server<br/>198.51.100.234<br/>service victim<br/>cyberlab-attack-us26-b3-g2-smtp-victim:latest"]
  end
  n1 -- "90 frames" --> n0
  n0 -- "82 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.235` | `9e:48:49:ff:18:1b` | `generator` (`cyberlab-attack-us26-b3-g2-smtp-generator:latest`) | 82 | 90 | Docker, while the lab ran |
| Server | `198.51.100.234` | `6a:38:d4:5b:28:d7` | `victim` (`cyberlab-attack-us26-b3-g2-smtp-victim:latest`) | 90 | 82 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.234` (`victim`), `198.51.100.235` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## What it contains


### Exchange

30 of 172 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.235
  participant p1 as Server<br/>198.51.100.234
  p0->>p1: [1] 0.000 s TCP 38016 → 25 [SYN]
  p1-->>p0: [4] 0.007 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [6] 0.007 s SMTP C: EHLO ws-alice.lab.test
  p1-->>p0: [8] 0.008 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124; …
  p0->>p1: [9] 0.008 s SMTP C: MAIL FROM:#lt;alice@lab.test#gt;
  p1-->>p0: [10] 0.013 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [11] 0.013 s SMTP C: RCPT TO:#lt;bob@lab.test#gt;
  p1-->>p0: [12] 0.024 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [13] 0.024 s SMTP C: DATA
  p1-->>p0: [14] 0.024 s SMTP S: 354 End data with #lt;CR#gt;#lt;LF#gt;.#lt;CR#gt;#lt;LF#gt;
  p0->>p1: [15] 0.024 s SMTP/IMF from: alice@lab.test, subject: Q3 report and ti…
  p1-->>p0: [16] 0.027 s SMTP S: 250 2.0.0 Ok: queued as 44A236041DE6
  p0->>p1: [17] 0.027 s SMTP C: QUIT
  p1-->>p0: [18] 0.027 s SMTP S: 221 2.0.0 Bye
  p0->>p1: [22] 0.071 s TCP 38026 → 25 [SYN]
  p1-->>p0: [25] 0.072 s SMTP S: 220 mail.lab.test ESMTP Postfix
  p0->>p1: [27] 0.072 s SMTP C: EHLO ws-bob.lab.test
  p1-->>p0: [29] 0.072 s SMTP S: 250-mail.lab.test #124; PIPELINING #124; SIZE 10240000 #124;…
  p0->>p1: [30] 0.072 s SMTP C: MAIL FROM:#lt;bob@lab.test#gt;
  p1-->>p0: [31] 0.072 s SMTP S: 250 2.1.0 Ok
  p0->>p1: [32] 0.072 s SMTP C: RCPT TO:#lt;hr@lab.test#gt;
  p1-->>p0: [33] 0.073 s SMTP S: 250 2.1.5 Ok
  p0->>p1: [34] 0.073 s SMTP C: DATA
  p1-->>p0: [35] 0.073 s SMTP S: 354 End data with #lt;CR#gt;#lt;LF#gt;.#lt;CR#gt;#lt;LF#gt;
  p0->>p1: [36] 0.073 s SMTP/IMF from: bob@lab.test, subject: Minutes and timesh…
  p1-->>p0: [37] 0.078 s SMTP S: 250 2.0.0 Ok: queued as 50CDF6041DEC
  p0->>p1: [38] 0.078 s SMTP C: QUIT
  p1-->>p0: [39] 0.079 s SMTP S: 221 2.0.0 Bye
  p0->>p1: [43] 0.108 s TCP 38042 → 25 [SYN]
  p1-->>p0: [46] 0.109 s SMTP S: 220 mail.lab.test ESMTP Postfix
  Note over p0,p1: 142 more frame(s) not drawn, 56 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32"]
  y-axis "frames"
  bar [11, 10, 0, 21, 0, 25, 0, 9, 12, 15, 6, 0, 21, 15, 6, 11, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SMTP" : 100
  "TCP" : 64
  "SMTP/IMF" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:172 bytes:18298
  ip                                     frames:172 bytes:18298
    tcp                                  frames:172 bytes:18298
      smtp                               frames:108 bytes:13946
        imf                              frames:8 bytes:3984
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.235       <-> 198.51.100.234            90 8632 bytes      82 9666 bytes     172 18 kB         0.000000000         0.3250
```

Packets (first 40 of 172) (`tshark -n -r benign-lookalike.pcap`):

```text
    1   0.000000 198.51.100.235 → 198.51.100.234 TCP 74 38016 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2189750514 TSecr=0 WS=1024
    2   0.000021 198.51.100.234 → 198.51.100.235 TCP 74 25 → 38016 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3194839245 TSecr=2189750514 WS=1024
    3   0.000033 198.51.100.235 → 198.51.100.234 TCP 66 38016 → 25 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2189750514 TSecr=3194839245
    4   0.007327 198.51.100.234 → 198.51.100.235 SMTP 99 S: 220 mail.lab.test ESMTP Postfix
    5   0.007383 198.51.100.235 → 198.51.100.234 TCP 66 38016 → 25 [ACK] Seq=1 Ack=34 Win=64512 Len=0 TSval=2189750521 TSecr=3194839252
    6   0.007474 198.51.100.235 → 198.51.100.234 SMTP 90 C: EHLO ws-alice.lab.test
    7   0.007480 198.51.100.234 → 198.51.100.235 TCP 66 25 → 38016 [ACK] Seq=34 Ack=25 Win=65536 Len=0 TSval=3194839252 TSecr=2189750521
    8   0.007527 198.51.100.234 → 198.51.100.235 SMTP 230 S: 250-mail.lab.test | PIPELINING | SIZE 10240000 | VRFY | ETRN | STARTTLS | ENHANCEDSTATUSCODES | 8BITMIME | DSN | SMTPUTF8 | CHUNKING
    9   0.007585 198.51.100.235 → 198.51.100.234 SMTP 94 C: MAIL FROM:<alice@lab.test>
   10   0.013101 198.51.100.234 → 198.51.100.235 SMTP 80 S: 250 2.1.0 Ok
   11   0.013210 198.51.100.235 → 198.51.100.234 SMTP 90 C: RCPT TO:<bob@lab.test>
   12   0.023593 198.51.100.234 → 198.51.100.235 SMTP 80 S: 250 2.1.5 Ok
   13   0.023912 198.51.100.235 → 198.51.100.234 SMTP 72 C: DATA
   14   0.024005 198.51.100.234 → 198.51.100.235 SMTP 103 S: 354 End data with <CR><LF>.<CR><LF>
   15   0.024113 198.51.100.235 → 198.51.100.234 SMTP/IMF 934 from: alice@lab.test, subject: Q3 report and timesheets,  (text/plain) (application/pdf) | .
   16   0.027000 198.51.100.234 → 198.51.100.235 SMTP 104 S: 250 2.0.0 Ok: queued as 44A236041DE6
   17   0.027325 198.51.100.235 → 198.51.100.234 SMTP 72 C: QUIT
   18   0.027420 198.51.100.234 → 198.51.100.235 SMTP 81 S: 221 2.0.0 Bye
   19   0.027429 198.51.100.234 → 198.51.100.235 TCP 66 25 → 38016 [FIN, ACK] Seq=316 Ack=957 Win=65536 Len=0 TSval=3194839272 TSecr=2189750541
   20   0.027451 198.51.100.235 → 198.51.100.234 TCP 66 38016 → 25 [FIN, ACK] Seq=957 Ack=317 Win=64512 Len=0 TSval=2189750541 TSecr=3194839272
   21   0.027460 198.51.100.234 → 198.51.100.235 TCP 66 25 → 38016 [ACK] Seq=317 Ack=958 Win=65536 Len=0 TSval=3194839272 TSecr=2189750541
   22   0.070938 198.51.100.235 → 198.51.100.234 TCP 74 38026 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2189750585 TSecr=0 WS=1024
   23   0.070976 198.51.100.234 → 198.51.100.235 TCP 74 25 → 38026 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3194839316 TSecr=2189750585 WS=1024
   24   0.070994 198.51.100.235 → 198.51.100.234 TCP 66 38026 → 25 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2189750585 TSecr=3194839316
   25   0.071588 198.51.100.234 → 198.51.100.235 SMTP 99 S: 220 mail.lab.test ESMTP Postfix
   26   0.071636 198.51.100.235 → 198.51.100.234 TCP 66 38026 → 25 [ACK] Seq=1 Ack=34 Win=64512 Len=0 TSval=2189750585 TSecr=3194839316
   27   0.071849 198.51.100.235 → 198.51.100.234 SMTP 88 C: EHLO ws-bob.lab.test
   28   0.071860 198.51.100.234 → 198.51.100.235 TCP 66 25 → 38026 [ACK] Seq=34 Ack=23 Win=65536 Len=0 TSval=3194839317 TSecr=2189750586
   29   0.071892 198.51.100.234 → 198.51.100.235 SMTP 230 S: 250-mail.lab.test | PIPELINING | SIZE 10240000 | VRFY | ETRN | STARTTLS | ENHANCEDSTATUSCODES | 8BITMIME | DSN | SMTPUTF8 | CHUNKING
   30   0.071986 198.51.100.235 → 198.51.100.234 SMTP 92 C: MAIL FROM:<bob@lab.test>
   31   0.072210 198.51.100.234 → 198.51.100.235 SMTP 80 S: 250 2.1.0 Ok
   32   0.072260 198.51.100.235 → 198.51.100.234 SMTP 89 C: RCPT TO:<hr@lab.test>
   33   0.073328 198.51.100.234 → 198.51.100.235 SMTP 80 S: 250 2.1.5 Ok
   34   0.073384 198.51.100.235 → 198.51.100.234 SMTP 72 C: DATA
   35   0.073421 198.51.100.234 → 198.51.100.235 SMTP 103 S: 354 End data with <CR><LF>.<CR><LF>
   36   0.073494 198.51.100.235 → 198.51.100.234 SMTP/IMF 1149 from: bob@lab.test, subject: Minutes and timesheet,  (text/plain) (application/vnd.openxmlformats-officedocument.wordprocessingml.documen …
   37   0.078220 198.51.100.234 → 198.51.100.235 SMTP 104 S: 250 2.0.0 Ok: queued as 50CDF6041DEC
   38   0.078431 198.51.100.235 → 198.51.100.234 SMTP 72 C: QUIT
   39   0.078558 198.51.100.234 → 198.51.100.235 SMTP 81 S: 221 2.0.0 Bye
   40   0.078577 198.51.100.234 → 198.51.100.235 TCP 66 25 → 38026 [FIN, ACK] Seq=316 Ack=1167 Win=68608 Len=0 TSval=3194839323 TSecr=2189750592
… 132 more
```

</details>

## Mechanism

_Not written yet: add `mechanism.md` to the lab (how the attack or protocol works, what this trace shows of it, references), then run `cyberlab doc <lab>`._

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "smtp.req.command == \"DATA\"", "min": 8, "claim": "8 ordinary messages sent"},
  {"filter": "smtp.response.code == 550", "min": 1, "claim": "one mistyped recipient rejected"},
  {"filter": "smtp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 172 frames (1..10000)
- PASS 'smtp.req.command == "DATA"' matches 8 frame(s), expected 8..∞ [claim: 8 ordinary messages sent]
- PASS 'smtp.response.code == 550' matches 1 frame(s), expected 1..∞ [claim: one mistyped recipient rejected]
- PASS 'smtp' matches 108 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-lookalike"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-lookalike.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign-lookalike.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> benign-lookalike`
- **Environment:** `MODE=benign-lookalike`, `PCAP=benign-lookalike`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-lookalike.pcap tcp port 25` (network of `service:victim`) |
| generator | `cyberlab-attack-us26-b3-g2-smtp-generator:latest` | `victim benign-lookalike` |
| victim | `cyberlab-attack-us26-b3-g2-smtp-victim:latest` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-attack-us26-b3-g2-smtp-generator:latest` | `sha256:765516cbb340` | — | linux/arm64 |
| `cyberlab-attack-us26-b3-g2-smtp-victim:latest` | `sha256:cbef52f6dc3c` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `789874b686cdc449…` | same |
| [`client/run.sh`](../client/run.sh) | `ad74593ade72961c…` | same |

Generator output (last 15 lines of [`benign-lookalike.generator.log`](benign-lookalike.generator.log)):

```text
 -> To: alice@lab.test,bobb@lab.test,bob@lab.test
 -> From: hr@lab.test
 -> Subject: All-hands Friday
 -> Message-Id: <20261206084225.000010@a6f4548e3d43>
 -> X-Mailer: swaks v20201014.0 jetmore.org/john/code/swaks/
 -> 
 -> Reminder: all-hands on Friday at 10:00.
 -> 
 -> 
 -> .
<-  250 2.0.0 Ok: queued as 59EFB6041DEC
 -> QUIT
<-  221 2.0.0 Bye
=== Connection closed with remote host.
mode benign-lookalike done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`smtp-benign2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-lookalike` with the copy as `<lab-dir>`. It regenerates `out/benign-lookalike.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
