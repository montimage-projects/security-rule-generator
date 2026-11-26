# benign-typo.pcap

<!-- Written by cyberlab 1.4.0 on 2026-11-26T22:21:05Z; regenerate with: cyberlab doc <lab> benign-typo.pcap -->

One mistyped password (one 530) then a successful login (230) in the same session; at most 2 x 530 in any 60 s; rule 230: stays silent.

| | |
|---|---|
| Mission | Produce verified FTP password-guessing traces (attack and benign) against a real FTP server, for mmt-security rule 230 |
| Lab | `230.ftp_bruteforce` |
| Origin | **lab capture** |
| Created | 2026-11-26T22:20:48Z |
| Frames | 27 (ether, pcap) |
| Duration | 0.042522 seconds (first packet 2026-11-26 22:20:44.017287 UTC) |
| Size | 2665 bytes |
| SHA-256 | `c196c21d654c0e937092b7b4e3df6da76ef2440e402a7598aab19b4fdaf2f0f7` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Client `172.26.0.2`** (lab service `generator`, `python:3.12-slim`) talks to **Server `172.26.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.26.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>172.26.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n1 -- "14 frames" --> n0
  n0 -- "13 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.26.0.2` | `f2:39:99:d2:f6:01` | `generator` (`python:3.12-slim`) | 13 | 14 | Docker, while the lab ran |
| Server | `172.26.0.1` | `b2:7e:ce:48:f6:9a` | `victim` (built from `victim-image/`) | 14 | 13 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** FTP over TCP 21 (cleartext, not FTPS)
- **Made for:** mmt-rule-generator: test_rule.sh --attack/--benign for rule 230, probe_attrs.sh on ftp.packet_response_code ip.src ip.dst
- **Mission scope:** FTP brute force (ATT&CK T1110.001) against a real FTP server (ProFTPD), cleartext on TCP 21, for an mmt-security rule
- **Requested:** 2026-11-26: rule 230 evidence requested by mmt-rule-generator → attack, attack-session, benign, benign-typo

### Exchange

19 of 27 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.26.0.2
  participant p1 as Server<br/>172.26.0.1
  p0->>p1: [1] 0.000 s TCP 47484 → 21 [SYN]
  p1-->>p0: [4] 0.001 s FTP Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
  p0->>p1: [6] 0.001 s FTP Request: USER testuser
  p1-->>p0: [8] 0.002 s FTP Response: 331 Password required for testuser
  p0->>p1: [9] 0.002 s FTP Request: PASS wrongpass
  p1-->>p0: [10] 0.023 s FTP Response: 530 Login incorrect.
  p0->>p1: [11] 0.023 s FTP Request: USER testuser
  p1-->>p0: [12] 0.024 s FTP Response: 331 Password required for testuser
  p0->>p1: [13] 0.024 s FTP Request: PASS testpass
  p1-->>p0: [14] 0.041 s FTP Response: 230 User testuser logged in
  p0->>p1: [15] 0.041 s FTP Request: TYPE A
  p1-->>p0: [16] 0.041 s FTP Response: 200 Type set to A
  p0->>p1: [17] 0.041 s FTP Request: PASV
  p1-->>p0: [18] 0.041 s FTP Response: 227 Entering Passive Mode (172,26,0,1,117,…
  p0->>p1: [19] 0.042 s FTP Request: NLST
  p1-->>p0: [20] 0.042 s FTP Response: 150 Opening ASCII mode data connection for…
  p1-->>p0: [21] 0.042 s FTP Response: 226 Transfer complete
  p0->>p1: [23] 0.042 s FTP Request: QUIT
  p1-->>p0: [24] 0.042 s FTP Response: 221 Goodbye.
  Note over p0,p1: 8 more frame(s) not drawn, 8 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036", "0.038", "0.04", "0.042"]
  y-axis "frames"
  bar [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 7, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "FTP" : 18
  "TCP" : 9
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:27 bytes:2209
  ip                                     frames:27 bytes:2209
    tcp                                  frames:27 bytes:2209
      ftp                                frames:18 bytes:1599
        ftp.current-working-directory    frames:18 bytes:1599
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.26.0.2           <-> 172.26.0.1                14 1256 bytes      13 953 bytes      27 2209 bytes     0.000000000         0.0425
```

Packets (`tshark -n -r benign-typo.pcap`):

```text
    1   0.000000   172.26.0.2 → 172.26.0.1   TCP 74 47484 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1865962612 TSecr=0 WS=1024
    2   0.000039   172.26.0.1 → 172.26.0.2   TCP 74 21 → 47484 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=637135821 TSecr=1865962612 WS=1024
    3   0.000063   172.26.0.2 → 172.26.0.1   TCP 66 47484 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1865962612 TSecr=637135821
    4   0.001192   172.26.0.1 → 172.26.0.2   FTP 109 Response: 220 ProFTPD Server (lab ftp) [172.26.0.1]
    5   0.001246   172.26.0.2 → 172.26.0.1   TCP 66 47484 → 21 [ACK] Seq=1 Ack=44 Win=64512 Len=0 TSval=1865962613 TSecr=637135822
    6   0.001403   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
    7   0.001444   172.26.0.1 → 172.26.0.2   TCP 66 21 → 47484 [ACK] Seq=44 Ack=16 Win=65536 Len=0 TSval=637135823 TSecr=1865962614
    8   0.001581   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
    9   0.001698   172.26.0.2 → 172.26.0.1   FTP 82 Request: PASS wrongpass
   10   0.023208   172.26.0.1 → 172.26.0.2   FTP 88 Response: 530 Login incorrect.
   11   0.023376   172.26.0.2 → 172.26.0.1   FTP 81 Request: USER testuser
   12   0.023528   172.26.0.1 → 172.26.0.2   FTP 102 Response: 331 Password required for testuser
   13   0.023595   172.26.0.2 → 172.26.0.1   FTP 81 Request: PASS testpass
   14   0.040978   172.26.0.1 → 172.26.0.2   FTP 95 Response: 230 User testuser logged in
   15   0.041099   172.26.0.2 → 172.26.0.1   FTP 74 Request: TYPE A
   16   0.041183   172.26.0.1 → 172.26.0.2   FTP 85 Response: 200 Type set to A
   17   0.041249   172.26.0.2 → 172.26.0.1   FTP 72 Request: PASV
   18   0.041385   172.26.0.1 → 172.26.0.2   FTP 114 Response: 227 Entering Passive Mode (172,26,0,1,117,49).
   19   0.041869   172.26.0.2 → 172.26.0.1   FTP 72 Request: NLST
   20   0.041980   172.26.0.1 → 172.26.0.2   FTP 120 Response: 150 Opening ASCII mode data connection for file list
   21   0.042229   172.26.0.1 → 172.26.0.2   FTP 89 Response: 226 Transfer complete
   22   0.042307   172.26.0.2 → 172.26.0.1   TCP 66 47484 → 21 [ACK] Seq=82 Ack=311 Win=64512 Len=0 TSval=1865962655 TSecr=637135863
   23   0.042372   172.26.0.2 → 172.26.0.1   FTP 72 Request: QUIT
   24   0.042446   172.26.0.1 → 172.26.0.2   FTP 80 Response: 221 Goodbye.
   25   0.042490   172.26.0.1 → 172.26.0.2   TCP 66 21 → 47484 [FIN, ACK] Seq=325 Ack=88 Win=65536 Len=0 TSval=637135864 TSecr=1865962655
   26   0.042517   172.26.0.2 → 172.26.0.1   TCP 66 47484 → 21 [FIN, ACK] Seq=88 Ack=326 Win=64512 Len=0 TSval=1865962655 TSecr=637135864
   27   0.042522   172.26.0.1 → 172.26.0.2   TCP 66 21 → 47484 [ACK] Seq=326 Ack=89 Win=65536 Len=0 TSval=637135864 TSecr=1865962655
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
  participant C as Client (generator)
  participant S as Server (ProFTPD)
  C->>S: USER testuser, PASS with a mistyped password
  S-->>C: 530 Login incorrect
  C->>S: USER testuser, PASS with the right password
  S-->>C: 230 logged in
  C->>S: LIST, then QUIT
```

A user who mistypes the password once and then logs in: exactly one `530` reply followed by `230`. Real capture; it is under rule 230's threshold of 5 x 530 in 60 s, so the rule stays silent.

### References

- [RFC 959: File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959) — the `USER`/`PASS` commands and the `230`, `331` and `530` replies.
- [MITRE ATT&CK T1110.001: Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique and how it is detected.
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — the weakness the attack exploits.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.response.code == 530", "min": 1, "max": 2, "claim": "one mistyped password: at most 2 x 530 in the trace"},
  {"filter": "ftp.response.code == 530", "window": 60, "max": 2, "claim": "under the rule 230 threshold in any 60 s"},
  {"filter": "ftp.response.code == 230", "min": 1, "claim": "the retry succeeds"},
  {"filter": "ftp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 27 frames (1..10000)
- PASS 'ftp.response.code == 530' matches 1 frame(s), expected 1..2 [claim: one mistyped password: at most 2 x 530 in the trace]
- PASS 'ftp.response.code == 530' matches 1 frame(s), at most 1 in any 60 s window, expected 0..2 in 60 s [claim: under the rule 230 threshold in any 60 s]
- PASS 'ftp.response.code == 230' matches 1 frame(s), expected 1..∞ [claim: the retry succeeds]
- PASS 'ftp' matches 18 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign-typo"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign-typo.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign-typo.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule depends on a count in a time window; a real server (ProFTPD) adds the failed-login delay and real framing
- **Server/client:** ProFTPD built from pinned Debian (victim-image/), Python 3.12 stdlib ftplib client (python:3.12-slim)
- **Command:** `cyberlab run <lab> benign-typo`
- **Environment:** `MODE=benign-typo`, `PCAP=benign-typo`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign-typo.pcap tcp port 21` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/attack.py victim benign-typo` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:2dfcb122f1c2` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/arm64/v8 |
| `cyberlab-230-ftp-bruteforce-victim:latest` | `sha256:e0b600a1ecf9` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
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

Generator output (last 3 lines of [`benign-typo.generator.log`](benign-typo.generator.log)):

```text
failed wrongpass 530 Login incorrect.
login ok testpass
benign-typo: 1 failed login(s), 1 successful
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`230.ftp_bruteforce`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign-typo` with the copy as `<lab-dir>`. It regenerates `out/benign-typo.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
