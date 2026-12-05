# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:56:10Z; regenerate with: cyberlab doc <lab> benign.pcap -->

STOR report-q4.txt and backup-20261205.tar.gz, LIST, RETR; rule 1091201 stays silent.

| | |
|---|---|
| Mission | Caldera "Exfil Compressed Archive to FTP Server" (attack) vs ordinary FTP uploads and downloads (benign), for a Snort 3 rule |
| Standards | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) |
| Lab | `1091201.sg2_caldera_ftp_exfil` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:56:09Z |
| Frames | 137 (ether, pcap) |
| Duration | 0.032155 seconds (first packet 2026-12-05 20:56:03.051372 UTC) |
| Size | 13162 bytes |
| SHA-256 | `5727673dd6fd25767fa26d2a2f6b6a4f1c07aff2874d8f2479146e5f5b1acec2` |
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
  n0 -- "72 frames" --> n1
  n1 -- "65 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `d2:d7:4a:f0:8a:38` | `generator` (`snortg2/kali-tools:20261205`) | 72 | 65 | Docker, while the lab ran |
| Server | `172.28.0.1` | `e6:c7:37:ee:a9:e5` | `victim` (`snortg2/kali-tools:20261205`) | 65 | 72 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** Caldera stockpile abilities 300157e5 "Compress staged directory" and d754878c "Exfil Compressed Archive to FTP Server" (github.com/mitre/stockpile, linux sh commands) → the same shell commands (curl -T) with the facts filled in; the Caldera server and agent are not run (source-faithful emulator)

## What it contains

- **Protocol:** FTP over TCP 21 (passive data)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** exfiltration of a staged archive over cleartext FTP (T1048.003) as Caldera stockpile does it; pyftpdlib server
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 137 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 57210 → 21 [SYN]
  p1-->>p0: [4] 0.000 s FTP Response: 220 pyftpdlib 2.2.0 ready.
  p0->>p1: [6] 0.000 s FTP Request: USER labuser
  p1-->>p0: [8] 0.000 s FTP Response: 331 Username ok, send password.
  p0->>p1: [9] 0.001 s FTP Request: PASS labpass
  p1-->>p0: [10] 0.001 s FTP Response: 230 Login successful.
  p0->>p1: [11] 0.001 s FTP Request: PWD
  p1-->>p0: [12] 0.001 s FTP Response: 257 #quot;/#quot; is the current directory.
  p0->>p1: [13] 0.001 s FTP Request: EPSV
  p1-->>p0: [14] 0.001 s FTP Response: 229 Entering extended passive mode (#124;#124;#124;406…
  p0->>p1: [15] 0.001 s TCP 53912 → 40619 [SYN]
  p0->>p1: [18] 0.001 s FTP Request: TYPE I
  p1-->>p0: [19] 0.001 s FTP Response: 200 Type set to: Binary.
  p0->>p1: [20] 0.001 s FTP Request: STOR report-q4.txt
  p1-->>p0: [21] 0.007 s FTP Response: 125 Data connection already open. Transfer…
  p0->>p1: [22] 0.007 s FTP-DATA FTP Data: 17 bytes (EPASV) (TYPE I)
  p1-->>p0: [27] 0.007 s FTP Response: 226 Transfer complete.
  p0->>p1: [29] 0.007 s FTP Request: QUIT
  p1-->>p0: [30] 0.007 s FTP Response: 221 Goodbye.
  p0->>p1: [34] 0.014 s TCP 57220 → 21 [SYN]
  p1-->>p0: [37] 0.014 s FTP Response: 220 pyftpdlib 2.2.0 ready.
  p0->>p1: [39] 0.014 s FTP Request: USER labuser
  p1-->>p0: [41] 0.014 s FTP Response: 331 Username ok, send password.
  p0->>p1: [42] 0.014 s FTP Request: PASS labpass
  p1-->>p0: [43] 0.014 s FTP Response: 230 Login successful.
  p0->>p1: [44] 0.014 s FTP Request: PWD
  p1-->>p0: [45] 0.014 s FTP Response: 257 #quot;/#quot; is the current directory.
  p0->>p1: [46] 0.014 s FTP Request: EPSV
  p1-->>p0: [47] 0.014 s FTP Response: 229 Entering extended passive mode (#124;#124;#124;554…
  p0->>p1: [48] 0.014 s TCP 33474 → 55469 [SYN]
  Note over p0,p1: 107 more frame(s) not drawn, 59 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032"]
  y-axis "frames"
  bar [20, 0, 0, 13, 0, 0, 3, 31, 0, 0, 0, 11, 23, 0, 0, 31, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 67
  "FTP" : 66
  "FTP-DATA" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:137 bytes:10946
  ip                                     frames:137 bytes:10946
    tcp                                  frames:137 bytes:10946
      ftp                                frames:66 bytes:5814
        ftp.current-working-directory    frames:66 bytes:5814
      ftp-data                           frames:4 bytes:582
        ftp-data.setup-frame             frames:4 bytes:582
          ftp-data.setup-method          frames:4 bytes:582
            ftp-data.command             frames:4 bytes:582
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                65 5671 bytes      72 5275 bytes     137 10 kB         0.000000000         0.0322
```

Packets (first 40 of 137) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 57210 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707340534 TSecr=0 WS=1024
    2   0.000012   172.28.0.1 → 172.28.0.2   TCP 74 21 → 57210 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291490198 TSecr=707340534 WS=1024
    3   0.000021   172.28.0.2 → 172.28.0.1   TCP 66 57210 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707340534 TSecr=4291490198
    4   0.000356   172.28.0.1 → 172.28.0.2   FTP 94 Response: 220 pyftpdlib 2.2.0 ready.
    5   0.000372   172.28.0.2 → 172.28.0.1   TCP 66 57210 → 21 [ACK] Seq=1 Ack=29 Win=64512 Len=0 TSval=707340535 TSecr=4291490199
    6   0.000423   172.28.0.2 → 172.28.0.1   FTP 80 Request: USER labuser
    7   0.000439   172.28.0.1 → 172.28.0.2   TCP 66 21 → 57210 [ACK] Seq=29 Ack=15 Win=65536 Len=0 TSval=4291490199 TSecr=707340535
    8   0.000474   172.28.0.1 → 172.28.0.2   FTP 99 Response: 331 Username ok, send password.
    9   0.000506   172.28.0.2 → 172.28.0.1   FTP 80 Request: PASS labpass
   10   0.000535   172.28.0.1 → 172.28.0.2   FTP 89 Response: 230 Login successful.
   11   0.000555   172.28.0.2 → 172.28.0.1   FTP 71 Request: PWD
   12   0.000591   172.28.0.1 → 172.28.0.2   FTP 101 Response: 257 "/" is the current directory.
   13   0.000675   172.28.0.2 → 172.28.0.1   FTP 72 Request: EPSV
   14   0.000868   172.28.0.1 → 172.28.0.2   FTP 115 Response: 229 Entering extended passive mode (|||40619|).
   15   0.000967   172.28.0.2 → 172.28.0.1   TCP 74 53912 → 40619 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707340535 TSecr=0 WS=1024
   16   0.000984   172.28.0.1 → 172.28.0.2   TCP 74 40619 → 53912 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291490199 TSecr=707340535 WS=1024
   17   0.000996   172.28.0.2 → 172.28.0.1   TCP 66 53912 → 40619 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707340535 TSecr=4291490199
   18   0.001024   172.28.0.2 → 172.28.0.1   FTP 74 Request: TYPE I
   19   0.001111   172.28.0.1 → 172.28.0.2   FTP 92 Response: 200 Type set to: Binary.
   20   0.001127   172.28.0.2 → 172.28.0.1   FTP 86 Request: STOR report-q4.txt
   21   0.006653   172.28.0.1 → 172.28.0.2   FTP 120 Response: 125 Data connection already open. Transfer starting.
   22   0.006729   172.28.0.2 → 172.28.0.1   FTP-DATA 83 FTP Data: 17 bytes (EPASV) (TYPE I)
   23   0.006740   172.28.0.1 → 172.28.0.2   TCP 66 40619 → 53912 [ACK] Seq=1 Ack=18 Win=65536 Len=0 TSval=4291490205 TSecr=707340541
   24   0.006755   172.28.0.2 → 172.28.0.1   TCP 66 53912 → 40619 [FIN, ACK] Seq=18 Ack=1 Win=64512 Len=0 TSval=707340541 TSecr=4291490205
   25   0.006829   172.28.0.1 → 172.28.0.2   TCP 66 40619 → 53912 [FIN, ACK] Seq=1 Ack=19 Win=65536 Len=0 TSval=4291490205 TSecr=707340541
   26   0.006847   172.28.0.2 → 172.28.0.1   TCP 66 53912 → 40619 [ACK] Seq=19 Ack=2 Win=64512 Len=0 TSval=707340541 TSecr=4291490205
   27   0.006901   172.28.0.1 → 172.28.0.2   FTP 90 Response: 226 Transfer complete.
   28   0.006910   172.28.0.2 → 172.28.0.1   TCP 66 57210 → 21 [ACK] Seq=68 Ack=273 Win=64512 Len=0 TSval=707340541 TSecr=4291490205
   29   0.006939   172.28.0.2 → 172.28.0.1   FTP 72 Request: QUIT
   30   0.006991   172.28.0.1 → 172.28.0.2   FTP 80 Response: 221 Goodbye.
   31   0.007000   172.28.0.2 → 172.28.0.1   TCP 66 57210 → 21 [FIN, ACK] Seq=74 Ack=287 Win=64512 Len=0 TSval=707340541 TSecr=4291490205
   32   0.007011   172.28.0.1 → 172.28.0.2   TCP 66 21 → 57210 [FIN, ACK] Seq=287 Ack=75 Win=65536 Len=0 TSval=4291490205 TSecr=707340541
   33   0.007018   172.28.0.2 → 172.28.0.1   TCP 66 57210 → 21 [ACK] Seq=75 Ack=288 Win=64512 Len=0 TSval=707340541 TSecr=4291490205
   34   0.013824   172.28.0.2 → 172.28.0.1   TCP 74 57220 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707340548 TSecr=0 WS=1024
   35   0.013847   172.28.0.1 → 172.28.0.2   TCP 74 21 → 57220 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291490212 TSecr=707340548 WS=1024
   36   0.013863   172.28.0.2 → 172.28.0.1   TCP 66 57220 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707340548 TSecr=4291490212
   37   0.014010   172.28.0.1 → 172.28.0.2   FTP 94 Response: 220 pyftpdlib 2.2.0 ready.
   38   0.014025   172.28.0.2 → 172.28.0.1   TCP 66 57220 → 21 [ACK] Seq=1 Ack=29 Win=64512 Len=0 TSval=707340548 TSecr=4291490212
   39   0.014056   172.28.0.2 → 172.28.0.1   FTP 80 Request: USER labuser
   40   0.014068   172.28.0.1 → 172.28.0.2   TCP 66 21 → 57220 [ACK] Seq=29 Ack=15 Win=65536 Len=0 TSval=4291490212 TSecr=707340548
… 97 more
```

</details>

## Mechanism: Caldera FTP exfiltration (T1048.003)

**Who is who:** `generator` = compromised host where the Caldera ability commands run (bash + curl 8.x), `victim` = attacker's FTP drop server (pyftpdlib 2.2, TCP 21, passive data ports). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant A as agent host (curl)
  participant F as FTP server :21
  A->>F: USER/PASS, PWD, EPSV, TYPE I
  A->>F: STOR 20261205HHMMSS-exfil-<paw>-staged.tar.gz
  A->>F: archive bytes on the passive data connection
  F-->>A: 226 Transfer complete
```

Caldera's stockpile ability d754878c names the remote file `$(date '+%Y%m%d%H%M%S')-exfil-#{paw}-$(basename $LocalFile)` and uploads it with `curl -T`; the Windows variant builds the same name. The STOR argument is cleartext.

### In this trace

```mermaid
sequenceDiagram
  participant U as user (curl)
  participant F as FTP server
  U->>F: STOR report-q4.txt, STOR backup-20261205.tar.gz, LIST, RETR
  F-->>U: 226
```

### References

- [MITRE ATT&CK T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [Caldera stockpile ability d754878c](https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.request.command == \"STOR\"", "min": 2, "claim": "two ordinary uploads"},
  {"filter": "ftp.request.command == \"RETR\"", "min": 1},
  {"filter": "ftp.request.arg contains \"-exfil-\"", "max": 0},
  {"filter": "ftp", "min": 10, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 137 frames (1..5000)
- PASS 'ftp.request.command == "STOR"' matches 2 frame(s), expected 2..∞ [claim: two ordinary uploads]
- PASS 'ftp.request.command == "RETR"' matches 1 frame(s), expected 1..∞
- PASS 'ftp.request.arg contains "-exfil-"' matches 0 frame(s), expected 0..0
- PASS 'ftp' matches 66 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2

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
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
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
| [`docker-compose.yml`](../docker-compose.yml) | `038c21aa0bc35300…` | same |
| [`gen.sh`](../gen.sh) | `2b1b3d489eea2203…` | same |
| [`victim.sh`](../victim.sh) | `eac011d530c07252…` | same |

Generator output (last 3 lines of [`benign.generator.log`](benign.generator.log)):

```text
victim=172.28.0.1 mode=benign
-rw-r--r--   1 root     root          135 Dec 05 20:56 backup-20261205.tar.gz
-rw-r--r--   1 root     root           17 Dec 05 20:56 report-q4.txt
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091201.sg2_caldera_ftp_exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
