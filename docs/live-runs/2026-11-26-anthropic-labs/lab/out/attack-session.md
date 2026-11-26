# attack-session.pcap

<!-- Written by cyberlab 1.4.0 on 2026-11-26T22:21:05Z; regenerate with: cyberlab doc <lab> attack-session.pcap -->

Failed logins sent several per control connection (3 passwords per connection, 3 connections, 530 after each), all inside 60 s; no 230; rule 230: fires.

| | |
|---|---|
| Mission | Produce verified FTP password-guessing traces (attack and benign) against a real FTP server, for mmt-security rule 230 |
| Lab | `230.ftp_bruteforce` |
| Origin | **lab capture** |
| Created | 2026-11-26T22:20:24Z |
| Frames | 65 (ether, pcap) |
| Duration | 0.590067 seconds (first packet 2026-11-26 22:20:19.860931 UTC) |
| Size | 6313 bytes |
| SHA-256 | `cf52fc14d0bf790ca37552b3f555e3935aaadf60004e6e00b12821e008938b18` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Attacker `172.26.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.26.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.26.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.26.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "33 frames" --> n1
  n1 -- "32 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.26.0.2` | `42:0d:88:bf:9b:30` | `generator` (`python:3.12-slim`) | 33 | 32 | Docker, while the lab ran |
| Victim | `172.26.0.1` | `66:d7:a0:22:c7:62` | `victim` (built from `victim-image/`) | 32 | 33 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** FTP over TCP 21 (cleartext, not FTPS)
- **Made for:** mmt-rule-generator: test_rule.sh --attack/--benign for rule 230, probe_attrs.sh on ftp.packet_response_code ip.src ip.dst
- **Mission scope:** FTP brute force (ATT&CK T1110.001) against a real FTP server (ProFTPD), cleartext on TCP 21, for an mmt-security rule
- **Requested:** 2026-11-26: rule 230 evidence requested by mmt-rule-generator → attack, attack-session, benign, benign-typo

### Exchange

30 of 65 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.26.0.2
  participant p1 as Victim<br/>172.26.0.1
  p0->>p1: [1] 0.000 s TCP 57344 → 21 [SYN]
  p1-->>p0: [4] 0.002 s FTP Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
  p0->>p1: [6] 0.002 s FTP Request: USER testuser
  p1-->>p0: [8] 0.003 s FTP Response: 331 Password required for testuser
  p0->>p1: [9] 0.003 s FTP Request: PASS 123456
  p1-->>p0: [10] 0.029 s FTP Response: 530 Login incorrect.
  p0->>p1: [11] 0.029 s FTP Request: USER testuser
  p1-->>p0: [12] 0.029 s FTP Response: 331 Password required for testuser
  p0->>p1: [13] 0.029 s FTP Request: PASS password
  p1-->>p0: [14] 0.047 s FTP Response: 530 Login incorrect.
  p0->>p1: [15] 0.047 s FTP Request: USER testuser
  p1-->>p0: [16] 0.047 s FTP Response: 331 Password required for testuser
  p0->>p1: [17] 0.047 s FTP Request: PASS admin
  p1-->>p0: [18] 0.061 s FTP Response: 530 Login incorrect.
  p0->>p1: [20] 0.061 s TCP 57346 → 21 [SYN]
  p1-->>p0: [25] 0.470 s FTP Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
  p0->>p1: [29] 0.470 s FTP Request: USER testuser
  p1-->>p0: [31] 0.471 s FTP Response: 331 Password required for testuser
  p0->>p1: [32] 0.471 s FTP Request: PASS qwerty
  p1-->>p0: [33] 0.498 s FTP Response: 530 Login incorrect.
  p0->>p1: [34] 0.498 s FTP Request: USER testuser
  p1-->>p0: [35] 0.498 s FTP Response: 331 Password required for testuser
  p0->>p1: [36] 0.498 s FTP Request: PASS letmein
  p1-->>p0: [37] 0.516 s FTP Response: 530 Login incorrect.
  p0->>p1: [38] 0.516 s FTP Request: USER testuser
  p1-->>p0: [39] 0.516 s FTP Response: 331 Password required for testuser
  p0->>p1: [40] 0.517 s FTP Request: PASS root
  p1-->>p0: [41] 0.532 s FTP Response: 530 Login incorrect.
  p0->>p1: [42] 0.533 s TCP 57354 → 21 [SYN]
  p1-->>p0: [45] 0.533 s FTP Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
  Note over p0,p1: 35 more frame(s) not drawn, 23 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38", "0.4", "0.42", "0.44", "0.46", "0.48", "0.5", "0.52", "0.54", "0.56", "0.58"]
  y-axis "frames"
  bar [9, 4, 4, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 4, 4, 11, 6, 4, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "FTP" : 39
  "TCP" : 26
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:65 bytes:5249
  ip                                     frames:65 bytes:5249
    tcp                                  frames:65 bytes:5249
      ftp                                frames:39 bytes:3473
        ftp.current-working-directory    frames:39 bytes:3473
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.26.0.2           <-> 172.26.0.1                32 2787 bytes      33 2462 bytes      65 5249 bytes     0.000000000         0.5901
```

Packets (first 40 of 65) (`tshark -n -r attack-session.pcap`):

```text
    1   0.000000   172.26.0.2 → 172.26.0.1   TCP 74 57344 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2752400175 TSecr=0 WS=1024
    2   0.000040   172.26.0.1 → 172.26.0.2   TCP 74 21 → 57344 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=93867587 TSecr=2752400175 WS=1024
    3   0.000080   172.26.0.2 → 172.26.0.1   TCP 66 57344 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2752400175 TSecr=93867587
    4   0.002057   172.26.0.1 → 172.26.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
    5   0.002150   172.26.0.2 → 172.26.0.1   TCP 66 57344 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=2752400177 TSecr=93867589
    6   0.002282   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
    7   0.002309   172.26.0.1 → 172.26.0.2   TCP 66 21 → 57344 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=93867589 TSecr=2752400177
    8   0.002570   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
    9   0.002714   172.26.0.2 → 172.26.0.1   FTP 79 Request: PASS 123456
   10   0.028715   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   11   0.028860   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   12   0.029011   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   13   0.029086   172.26.0.2 → 172.26.0.1   FTP 81 Request: PASS password
   14   0.046514   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   15   0.046633   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   16   0.046730   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   17   0.046787   172.26.0.2 → 172.26.0.1   FTP 78 Request: PASS admin
   18   0.060993   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   19   0.061076   172.26.0.1 → 172.26.0.2   TCP 66 21 → 57344 [FIN, ACK] Seq=218 Ack=86 Win=65536 Len=0 TSval=93867648 TSecr=2752400222
   20   0.061468   172.26.0.2 → 172.26.0.1   TCP 74 57346 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=865072486 TSecr=0 WS=1024
   21   0.061494   172.26.0.1 → 172.26.0.2   TCP 74 21 → 57346 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2081167907 TSecr=865072486 WS=1024
   22   0.061509   172.26.0.2 → 172.26.0.1   TCP 66 57346 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=865072486 TSecr=2081167907
   23   0.064778   172.26.0.1 → 172.26.0.2   TCP 66 [TCP Retransmission] 21 → 57344 [FIN, ACK] Seq=218 Ack=86 Win=65536 Len=0 TSval=93867652 TSecr=2752400222
   24   0.064798   172.26.0.2 → 172.26.0.1   TCP 78 57344 → 21 [ACK] Seq=86 Ack=219 Win=64512 Len=0 TSval=2752400240 TSecr=93867648 SLE=218 SRE=219
   25   0.469769   172.26.0.1 → 172.26.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
   26   0.469874   172.26.0.2 → 172.26.0.1   TCP 66 57346 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=865072894 TSecr=2081168315
   27   0.470240   172.26.0.2 → 172.26.0.1   TCP 66 57344 → 21 [FIN, ACK] Seq=86 Ack=219 Win=64512 Len=0 TSval=2752400645 TSecr=93867648
   28   0.470281   172.26.0.1 → 172.26.0.2   TCP 66 21 → 57344 [ACK] Seq=219 Ack=87 Win=65536 Len=0 TSval=93868057 TSecr=2752400645
   29   0.470366   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   30   0.470411   172.26.0.1 → 172.26.0.2   TCP 66 21 → 57346 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=2081168316 TSecr=865072895
   31   0.470588   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   32   0.470797   172.26.0.2 → 172.26.0.1   FTP 79 Request: PASS qwerty
   33   0.497917   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   34   0.498049   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   35   0.498194   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   36   0.498261   172.26.0.2 → 172.26.0.1   FTP 80 Request: PASS letmein
   37   0.516094   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   38   0.516241   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   39   0.516444   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   40   0.516559   172.26.0.2 → 172.26.0.1   FTP 77 Request: PASS root
… 25 more
```

</details>

## Mechanism: FTP brute force (password guessing)

**Who is who:** the attacker is the lab's `generator` service (Python `ftplib`, one control connection per guess); the victim is the `victim` service (ProFTPD on TCP 21, one account). Docker gives them new addresses on every run: each trace's document (`out/<trace>.md`) opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (ProFTPD, TCP 21)
  loop one TCP connection per guess
    V-->>A: 220 banner
    A->>V: USER testuser
    V-->>A: 331 password required
    A->>V: PASS guessed password
    Note over V: the server delays each failure
    V-->>A: 530 not logged in
  end
  Note over A,V: many 530 replies to one client in a short window is guessing
```

An attacker who knows or guesses a user name tries one password after another against the FTP login until one works. FTP (RFC 959) authenticates in cleartext on the control channel (TCP 21): the client sends `USER <name>`, the server answers `331` (password required), the client sends `PASS <password>`, and the server answers `230` (logged in) or `530` (not logged in). Each wrong guess therefore leaves a `PASS` request followed by a `530` reply on the wire.

What a detector keys on is the rate: many `530` replies to the same client, for the same user, within a short window. One failed login is a typing mistake; five or more in a few seconds is guessing. ProFTPD delays each `530`, which makes the timing in the trace realistic for a time-window rule.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (ProFTPD)
  loop 3 control connections
    loop 3 guesses on the same connection
      A->>V: USER testuser, then PASS with a common password
      V-->>A: 530 Login incorrect
    end
  end
  Note over A,V: no guess succeeds: no 230 reply
```

Nine guesses (`123456`, `password`, `admin`, `qwerty`, `letmein`, `root`, `test`, `ftp`, `welcome`), three per control connection (ProFTPD allows three failed logins per session), each answered by `530`. Real capture; rule 230 fires because it keys on the server/client address pair, not on the TCP port.

### References

- [RFC 959: File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959) — the `USER`/`PASS` commands and the `230`, `331` and `530` replies.
- [MITRE ATT&CK T1110.001: Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique and how it is detected.
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — the weakness the attack exploits.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.response.code == 530", "min": 5, "claim": "failed logins answered by 530"},
  {"filter": "ftp.response.code == 530", "window": 60, "min": 5, "claim": "at least 5 x 530 inside 60 s (rule 230 threshold)"},
  {"filter": "ftp.request.command == \"PASS\"", "distinct": "tcp.srcport", "max": 3, "claim": "several PASS attempts share one control connection"},
  {"filter": "ftp.response.code == 230", "max": 0, "claim": "no guess succeeds"},
  {"filter": "ftp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 65 frames (1..10000)
- PASS 'ftp.response.code == 530' matches 9 frame(s), expected 5..∞ [claim: failed logins answered by 530]
- PASS 'ftp.response.code == 530' matches 9 frame(s), at most 9 in any 60 s window, expected 5..∞ in 60 s [claim: at least 5 x 530 inside 60 s (rule 230 threshold)]
- PASS 'ftp.request.command == "PASS"' matches 9 frame(s) with 3 distinct tcp.srcport value(s), expected 0..3 [claim: several PASS attempts share one control connection]
- PASS 'ftp.response.code == 230' matches 0 frame(s), expected 0..0 [claim: no guess succeeds]
- PASS 'ftp' matches 39 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-session"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-session.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/attack-session.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule depends on a count in a time window; a real server (ProFTPD) adds the failed-login delay and real framing
- **Server/client:** ProFTPD built from pinned Debian (victim-image/), Python 3.12 stdlib ftplib client (python:3.12-slim)
- **Command:** `cyberlab run <lab> attack-session`
- **Environment:** `MODE=attack-session`, `PCAP=attack-session`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-session.pcap tcp port 21` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/attack.py victim attack-session` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| `cyberlab-230-ftp-bruteforce-victim:latest` | `sha256:b4196a8a43e2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:2dfcb122f1c2` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`attack.py`](../attack.py) | `e03fe7749564bf4c…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `4742e79404748288…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `57100fb49312c8c1…` | same |
| [`victim-image/proftpd.conf`](../victim-image/proftpd.conf) | `27a46edfff37b65a…` | same |

Generator output (last 10 lines of [`attack-session.generator.log`](attack-session.generator.log)):

```text
failed 123456 530 Login incorrect.
failed password 530 Login incorrect.
failed admin 530 Login incorrect.
failed qwerty 530 Login incorrect.
failed letmein 530 Login incorrect.
failed root 530 Login incorrect.
failed test 530 Login incorrect.
failed ftp 530 Login incorrect.
failed welcome 530 Login incorrect.
attack-session: 9 failed login(s), 0 successful
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`230.ftp_bruteforce`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-session` with the copy as `<lab-dir>`. It regenerates `out/attack-session.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
