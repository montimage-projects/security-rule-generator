# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:58:32Z; regenerate with: cyberlab doc <lab> attack.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | — |
| Standards | [T1110.001](https://attack.mitre.org/techniques/T1110/001/), [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) |
| Lab | `ftp-benign.proftpd` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:58:31Z |
| Frames | 110 (ether, pcap) |
| Duration | 2.446700 seconds (first packet 2026-12-05 20:58:24.084678 UTC) |
| Size | 10199 bytes |
| SHA-256 | `54ccea8feb4c3a7e7291cb567b5e06f8f35204973483cf4043e9a1a540351292` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.27.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "62 frames" --> n1
  n1 -- "48 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `02:08:5f:f4:d9:f9` | `generator` (`python:3.12-slim`) | 62 | 48 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `4a:23:6f:00:9e:b4` | `victim` (built from `victim-image/`) | 48 | 62 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces, as `mechanism.md` cites them: the brief has no `Standards:` line.

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | — |
| Weakness (CWE) | [CWE-307](https://cwe.mitre.org/data/definitions/307.html) | — |
| Attack pattern (CAPEC) | [CAPEC-49](https://capec.mitre.org/data/definitions/49.html) | — |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

## What it contains


### Exchange

30 of 110 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 37162 → 21 [SYN]
  p1-->>p0: [4] 0.001 s FTP Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
  p0->>p1: [6] 0.001 s FTP Request: USER testuser
  p1-->>p0: [8] 0.001 s FTP Response: 331 Password required for testuser
  p0->>p1: [9] 0.001 s FTP Request: PASS 123456
  p1-->>p0: [10] 0.015 s FTP Response: 530 Login incorrect.
  p0->>p1: [11] 0.015 s TCP 37164 → 21 [SYN]
  p1-->>p0: [14] 0.016 s FTP Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
  p0->>p1: [18] 0.016 s FTP Request: USER testuser
  p1-->>p0: [21] 0.016 s FTP Response: 331 Password required for testuser
  p0->>p1: [22] 0.016 s FTP Request: PASS password
  p1-->>p0: [23] 0.034 s FTP Response: 530 Login incorrect.
  p0->>p1: [24] 0.035 s TCP 37166 → 21 [SYN]
  p1-->>p0: [28] 0.418 s FTP Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
  p0->>p1: [31] 0.418 s FTP Request: USER testuser
  p1-->>p0: [35] 0.418 s FTP Response: 331 Password required for testuser
  p0->>p1: [36] 0.418 s FTP Request: PASS admin
  p1-->>p0: [37] 0.435 s FTP Response: 530 Login incorrect.
  p0->>p1: [38] 0.436 s TCP 37180 → 21 [SYN]
  p1-->>p0: [42] 0.820 s FTP Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
  p0->>p1: [45] 0.820 s FTP Request: USER testuser
  p1-->>p0: [49] 0.820 s FTP Response: 331 Password required for testuser
  p0->>p1: [50] 0.820 s FTP Request: PASS qwerty
  p1-->>p0: [51] 0.833 s FTP Response: 530 Login incorrect.
  p0->>p1: [52] 0.834 s TCP 37184 → 21 [SYN]
  p1-->>p0: [56] 1.222 s FTP Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
  p0->>p1: [59] 1.222 s FTP Request: USER testuser
  p1-->>p0: [63] 1.222 s FTP Response: 331 Password required for testuser
  p0->>p1: [64] 1.222 s FTP Request: PASS letmein
  p1-->>p0: [65] 1.243 s FTP Response: 530 Login incorrect.
  Note over p0,p1: 80 more frame(s) not drawn, 62 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4"]
  y-axis "frames"
  bar [27, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 14, 0, 0, 0, 13]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 70
  "FTP" : 40
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:110 bytes:8415
  ip                                     frames:110 bytes:8415
    tcp                                  frames:110 bytes:8415
      ftp                                frames:40 bytes:3667
        ftp.current-working-directory    frames:40 bytes:3667
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                48 4040 bytes      62 4375 bytes     110 8415 bytes     0.000000000         2.4467
```

Packets (first 40 of 110) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 37162 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200612512 TSecr=0 WS=1024
    2   0.000015   172.27.0.1 → 172.27.0.2   TCP 74 21 → 37162 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272961524 TSecr=3200612512 WS=1024
    3   0.000024   172.27.0.2 → 172.27.0.1   TCP 66 37162 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200612512 TSecr=1272961524
    4   0.000890   172.27.0.1 → 172.27.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
    5   0.000918   172.27.0.2 → 172.27.0.1   TCP 66 37162 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=3200612513 TSecr=1272961525
    6   0.000992   172.27.0.2 → 172.27.0.1   FTP 81 Request: USER testuser
    7   0.000999   172.27.0.1 → 172.27.0.2   TCP 66 21 → 37162 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=1272961525 TSecr=3200612513
    8   0.001104   172.27.0.1 → 172.27.0.2   FTP 102 Response: 331 Password required for testuser
    9   0.001196   172.27.0.2 → 172.27.0.1   FTP 79 Request: PASS 123456
   10   0.014577   172.27.0.1 → 172.27.0.2   FTP 88 Response: 530 Login incorrect.
   11   0.014970   172.27.0.2 → 172.27.0.1   TCP 74 37164 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200612527 TSecr=0 WS=1024
   12   0.014987   172.27.0.1 → 172.27.0.2   TCP 74 21 → 37164 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272961539 TSecr=3200612527 WS=1024
   13   0.014998   172.27.0.2 → 172.27.0.1   TCP 66 37164 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200612527 TSecr=1272961539
   14   0.015802   172.27.0.1 → 172.27.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
   15   0.015822   172.27.0.2 → 172.27.0.1   TCP 66 37164 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=3200612527 TSecr=1272961539
   16   0.015966   172.27.0.2 → 172.27.0.1   TCP 66 37162 → 21 [FIN, ACK] Seq=29 Ack=102 Win=64512 Len=0 TSval=3200612528 TSecr=1272961538
   17   0.016028   172.27.0.1 → 172.27.0.2   TCP 66 21 → 37162 [FIN, ACK] Seq=102 Ack=30 Win=65536 Len=0 TSval=1272961540 TSecr=3200612528
   18   0.016030   172.27.0.2 → 172.27.0.1   FTP 81 Request: USER testuser
   19   0.016043   172.27.0.1 → 172.27.0.2   TCP 66 21 → 37164 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=1272961540 TSecr=3200612528
   20   0.016046   172.27.0.2 → 172.27.0.1   TCP 66 37162 → 21 [ACK] Seq=30 Ack=103 Win=64512 Len=0 TSval=3200612528 TSecr=1272961540
   21   0.016214   172.27.0.1 → 172.27.0.2   FTP 102 Response: 331 Password required for testuser
   22   0.016278   172.27.0.2 → 172.27.0.1   FTP 81 Request: PASS password
   23   0.034431   172.27.0.1 → 172.27.0.2   FTP 88 Response: 530 Login incorrect.
   24   0.034944   172.27.0.2 → 172.27.0.1   TCP 74 37166 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200612547 TSecr=0 WS=1024
   25   0.034961   172.27.0.1 → 172.27.0.2   TCP 74 21 → 37166 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272961559 TSecr=3200612547 WS=1024
   26   0.034971   172.27.0.2 → 172.27.0.1   TCP 66 37166 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200612547 TSecr=1272961559
   27   0.075875   172.27.0.2 → 172.27.0.1   TCP 66 37164 → 21 [ACK] Seq=31 Ack=102 Win=64512 Len=0 TSval=3200612588 TSecr=1272961558
   28   0.417671   172.27.0.1 → 172.27.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.27.0.1]
   29   0.417708   172.27.0.2 → 172.27.0.1   TCP 66 37166 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=3200612929 TSecr=1272961941
   30   0.417849   172.27.0.2 → 172.27.0.1   TCP 66 37164 → 21 [FIN, ACK] Seq=31 Ack=102 Win=64512 Len=0 TSval=3200612929 TSecr=1272961558
   31   0.417904   172.27.0.2 → 172.27.0.1   FTP 81 Request: USER testuser
   32   0.417908   172.27.0.1 → 172.27.0.2   TCP 66 21 → 37166 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=1272961942 TSecr=3200612930
   33   0.417919   172.27.0.1 → 172.27.0.2   TCP 66 21 → 37164 [FIN, ACK] Seq=102 Ack=32 Win=65536 Len=0 TSval=1272961942 TSecr=3200612929
   34   0.417958   172.27.0.2 → 172.27.0.1   TCP 66 37164 → 21 [ACK] Seq=32 Ack=103 Win=64512 Len=0 TSval=3200612930 TSecr=1272961942
   35   0.418040   172.27.0.1 → 172.27.0.2   FTP 102 Response: 331 Password required for testuser
   36   0.418080   172.27.0.2 → 172.27.0.1   FTP 78 Request: PASS admin
   37   0.435399   172.27.0.1 → 172.27.0.2   FTP 88 Response: 530 Login incorrect.
   38   0.436072   172.27.0.2 → 172.27.0.1   TCP 74 37180 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200612948 TSecr=0 WS=1024
   39   0.436105   172.27.0.1 → 172.27.0.2   TCP 74 21 → 37180 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272961960 TSecr=3200612948 WS=1024
   40   0.436124   172.27.0.2 → 172.27.0.1   TCP 66 37180 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200612948 TSecr=1272961960
… 70 more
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
  loop 8 guesses, each on its own TCP connection
    A->>V: USER testuser, then PASS with a common password
    V-->>A: 530 Login incorrect
  end
  Note over A,V: no guess succeeds: no 230 reply
```

Eight logins as `testuser` with common passwords (`123456`, `password`, `admin`, `qwerty`, `letmein`, `root`, `test`, `ftp`), each on its own TCP connection, each answered by `530`.

### References

- [RFC 959: File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959) — the `USER`/`PASS` commands and the `230`, `331` and `530` replies.
- [MITRE ATT&CK T1110.001: Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique and how it is detected.
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — the weakness the attack exploits.
- [CAPEC-49: Password Brute Forcing](https://capec.mitre.org/data/definitions/49.html) — the attack pattern: its execution flow (try passwords for a known user, simplest first) is the method this lab follows; it names CWE-307 and maps to ATT&CK T1110.001.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.response.code == 530", "min": 5, "claim": "failed logins answered by 530"},
  {"filter": "ftp.request.command == \"PASS\"", "distinct": "tcp.srcport", "min": 5, "claim": "each attempt on its own TCP connection"},
  {"filter": "ftp.response.code == 230", "max": 0, "claim": "no guess succeeds"},
  {"filter": "ftp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 110 frames (1..10000)
- PASS 'ftp.response.code == 530' matches 8 frame(s), expected 5..∞ [claim: failed logins answered by 530]
- PASS 'ftp.request.command == "PASS"' matches 8 frame(s) with 8 distinct tcp.srcport value(s), expected 5..∞ [claim: each attempt on its own TCP connection]
- PASS 'ftp.response.code == 230' matches 0 frame(s), expected 0..0 [claim: no guess succeeds]
- PASS 'ftp' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 21` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/attack.py victim attack` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-ftp-benign-proftpd-victim:latest` | `sha256:fb14b1671092` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |
| base `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`attack.py`](../attack.py) | `4d1f5a5b91f4595f…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `f6311c581523fc2c…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `61fde4b692a9538a…` | same |
| [`victim-image/proftpd.conf`](../victim-image/proftpd.conf) | `27a46edfff37b65a…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
failed 123456 530 Login incorrect.
failed password 530 Login incorrect.
failed admin 530 Login incorrect.
failed qwerty 530 Login incorrect.
failed letmein 530 Login incorrect.
failed root 530 Login incorrect.
failed test 530 Login incorrect.
failed ftp 530 Login incorrect.
attack: 8 failed login(s), 0 successful
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`ftp-benign.proftpd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
