# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:55:55Z; regenerate with: cyberlab doc <lab> attack.pcap -->

2 agents: STOR <yyyymmddHHMMSS>-exfil-<paw>-staged.tar.gz; rule 1091201 fires.

| | |
|---|---|
| Mission | Caldera "Exfil Compressed Archive to FTP Server" (attack) vs ordinary FTP uploads and downloads (benign), for a Snort 3 rule |
| Standards | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) |
| Lab | `1091201.sg2_caldera_ftp_exfil` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:55:54Z |
| Frames | 66 (ether, pcap) |
| Duration | 2.026741 seconds (first packet 2026-12-05 20:55:44.530005 UTC) |
| Size | 8287 bytes |
| SHA-256 | `5692e3b93debad71119db065fbe637a98ae3019ae87d2862d5b67389dc0e4b9f` |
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
  n0 -- "36 frames" --> n1
  n1 -- "30 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.2` | `02:b6:60:ee:09:99` | `generator` (`snortg2/kali-tools:20261205`) | 36 | 30 | Docker, while the lab ran |
| Victim | `172.29.0.1` | `1e:55:51:a3:79:dc` | `victim` (`snortg2/kali-tools:20261205`) | 30 | 36 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 66 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.29.0.2
  participant p1 as Victim<br/>172.29.0.1
  p0->>p1: [1] 0.000 s TCP 59636 → 21 [SYN]
  p1-->>p0: [4] 0.000 s FTP Response: 220 pyftpdlib 2.2.0 ready.
  p0->>p1: [6] 0.000 s FTP Request: USER labuser
  p1-->>p0: [8] 0.001 s FTP Response: 331 Username ok, send password.
  p0->>p1: [9] 0.001 s FTP Request: PASS labpass
  p1-->>p0: [10] 0.001 s FTP Response: 230 Login successful.
  p0->>p1: [11] 0.001 s FTP Request: PWD
  p1-->>p0: [12] 0.001 s FTP Response: 257 #quot;/#quot; is the current directory.
  p0->>p1: [13] 0.001 s FTP Request: EPSV
  p1-->>p0: [14] 0.001 s FTP Response: 229 Entering extended passive mode (#124;#124;#124;434…
  p0->>p1: [15] 0.001 s TCP 55616 → 43493 [SYN]
  p0->>p1: [18] 0.001 s FTP Request: TYPE I
  p1-->>p0: [19] 0.001 s FTP Response: 200 Type set to: Binary.
  p0->>p1: [20] 0.001 s FTP Request: STOR 20261205205544-exfil-kxqvwd-staged.tar…
  p1-->>p0: [21] 0.007 s FTP Response: 125 Data connection already open. Transfer…
  p0->>p1: [22] 0.007 s FTP-DATA FTP Data: 1006 bytes (EPASV) (TYPE I)
  p1-->>p0: [27] 0.007 s FTP Response: 226 Transfer complete.
  p0->>p1: [29] 0.007 s FTP Request: QUIT
  p1-->>p0: [30] 0.007 s FTP Response: 221 Goodbye.
  p0->>p1: [34] 2.025 s TCP 59650 → 21 [SYN]
  p1-->>p0: [37] 2.025 s FTP Response: 220 pyftpdlib 2.2.0 ready.
  p0->>p1: [39] 2.025 s FTP Request: USER labuser
  p1-->>p0: [41] 2.025 s FTP Response: 331 Username ok, send password.
  p0->>p1: [42] 2.025 s FTP Request: PASS labpass
  p1-->>p0: [43] 2.025 s FTP Response: 230 Login successful.
  p0->>p1: [44] 2.025 s FTP Request: PWD
  p1-->>p0: [45] 2.026 s FTP Response: 257 #quot;/#quot; is the current directory.
  p0->>p1: [46] 2.026 s FTP Request: EPSV
  p1-->>p0: [47] 2.026 s FTP Response: 229 Entering extended passive mode (#124;#124;#124;392…
  p0->>p1: [48] 2.026 s TCP 35874 → 39253 [SYN]
  Note over p0,p1: 36 more frame(s) not drawn, 28 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 32
  "FTP" : 32
  "FTP-DATA" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:66 bytes:7207
  ip                                     frames:66 bytes:7207
    tcp                                  frames:66 bytes:7207
      ftp                                frames:32 bytes:2886
        ftp.current-working-directory    frames:32 bytes:2886
      ftp-data                           frames:2 bytes:2145
        ftp-data.setup-frame             frames:2 bytes:2145
          ftp-data.setup-method          frames:2 bytes:2145
            ftp-data.command             frames:2 bytes:2145
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                30 2584 bytes      36 4623 bytes      66 7207 bytes     0.000000000         2.0267
```

Packets (first 40 of 66) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   TCP 74 59636 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321708037 TSecr=0 WS=1024
    2   0.000030   172.29.0.1 → 172.29.0.2   TCP 74 21 → 59636 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684502354 TSecr=2321708037 WS=1024
    3   0.000049   172.29.0.2 → 172.29.0.1   TCP 66 59636 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321708037 TSecr=684502354
    4   0.000383   172.29.0.1 → 172.29.0.2   FTP 94 Response: 220 pyftpdlib 2.2.0 ready.
    5   0.000416   172.29.0.2 → 172.29.0.1   TCP 66 59636 → 21 [ACK] Seq=1 Ack=29 Win=64512 Len=0 TSval=2321708037 TSecr=684502354
    6   0.000447   172.29.0.2 → 172.29.0.1   FTP 80 Request: USER labuser
    7   0.000459   172.29.0.1 → 172.29.0.2   TCP 66 21 → 59636 [ACK] Seq=29 Ack=15 Win=65536 Len=0 TSval=684502354 TSecr=2321708037
    8   0.000523   172.29.0.1 → 172.29.0.2   FTP 99 Response: 331 Username ok, send password.
    9   0.000568   172.29.0.2 → 172.29.0.1   FTP 80 Request: PASS labpass
   10   0.000621   172.29.0.1 → 172.29.0.2   FTP 89 Response: 230 Login successful.
   11   0.000648   172.29.0.2 → 172.29.0.1   FTP 71 Request: PWD
   12   0.000726   172.29.0.1 → 172.29.0.2   FTP 101 Response: 257 "/" is the current directory.
   13   0.000755   172.29.0.2 → 172.29.0.1   FTP 72 Request: EPSV
   14   0.000869   172.29.0.1 → 172.29.0.2   FTP 115 Response: 229 Entering extended passive mode (|||43493|).
   15   0.000938   172.29.0.2 → 172.29.0.1   TCP 74 55616 → 43493 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321708038 TSecr=0 WS=1024
   16   0.000952   172.29.0.1 → 172.29.0.2   TCP 74 43493 → 55616 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684502355 TSecr=2321708038 WS=1024
   17   0.000965   172.29.0.2 → 172.29.0.1   TCP 66 55616 → 43493 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321708038 TSecr=684502355
   18   0.000998   172.29.0.2 → 172.29.0.1   FTP 74 Request: TYPE I
   19   0.001115   172.29.0.1 → 172.29.0.2   FTP 92 Response: 200 Type set to: Binary.
   20   0.001160   172.29.0.2 → 172.29.0.1   FTP 114 Request: STOR 20261205205544-exfil-kxqvwd-staged.tar.gz
   21   0.006641   172.29.0.1 → 172.29.0.2   FTP 120 Response: 125 Data connection already open. Transfer starting.
   22   0.006745   172.29.0.2 → 172.29.0.1   FTP-DATA 1072 FTP Data: 1006 bytes (EPASV) (TYPE I)
   23   0.006757   172.29.0.1 → 172.29.0.2   TCP 66 43493 → 55616 [ACK] Seq=1 Ack=1007 Win=66560 Len=0 TSval=684502361 TSecr=2321708044
   24   0.006791   172.29.0.2 → 172.29.0.1   TCP 66 55616 → 43493 [FIN, ACK] Seq=1007 Ack=1 Win=64512 Len=0 TSval=2321708044 TSecr=684502361
   25   0.006895   172.29.0.1 → 172.29.0.2   TCP 66 43493 → 55616 [FIN, ACK] Seq=1 Ack=1008 Win=66560 Len=0 TSval=684502361 TSecr=2321708044
   26   0.006932   172.29.0.2 → 172.29.0.1   TCP 66 55616 → 43493 [ACK] Seq=1008 Ack=2 Win=64512 Len=0 TSval=2321708044 TSecr=684502361
   27   0.007040   172.29.0.1 → 172.29.0.2   FTP 90 Response: 226 Transfer complete.
   28   0.007061   172.29.0.2 → 172.29.0.1   TCP 66 59636 → 21 [ACK] Seq=96 Ack=273 Win=64512 Len=0 TSval=2321708044 TSecr=684502361
   29   0.007098   172.29.0.2 → 172.29.0.1   FTP 72 Request: QUIT
   30   0.007188   172.29.0.1 → 172.29.0.2   FTP 80 Response: 221 Goodbye.
   31   0.007211   172.29.0.2 → 172.29.0.1   TCP 66 59636 → 21 [FIN, ACK] Seq=102 Ack=287 Win=64512 Len=0 TSval=2321708044 TSecr=684502361
   32   0.007238   172.29.0.1 → 172.29.0.2   TCP 66 21 → 59636 [FIN, ACK] Seq=287 Ack=103 Win=65536 Len=0 TSval=684502361 TSecr=2321708044
   33   0.007255   172.29.0.2 → 172.29.0.1   TCP 66 59636 → 21 [ACK] Seq=103 Ack=288 Win=64512 Len=0 TSval=2321708044 TSecr=684502361
   34   2.024734   172.29.0.2 → 172.29.0.1   TCP 74 59650 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2321710062 TSecr=0 WS=1024
   35   2.024771   172.29.0.1 → 172.29.0.2   TCP 74 21 → 59650 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=684504379 TSecr=2321710062 WS=1024
   36   2.024792   172.29.0.2 → 172.29.0.1   TCP 66 59650 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2321710062 TSecr=684504379
   37   2.025089   172.29.0.1 → 172.29.0.2   FTP 94 Response: 220 pyftpdlib 2.2.0 ready.
   38   2.025117   172.29.0.2 → 172.29.0.1   TCP 66 59650 → 21 [ACK] Seq=1 Ack=29 Win=64512 Len=0 TSval=2321710062 TSecr=684504379
   39   2.025195   172.29.0.2 → 172.29.0.1   FTP 80 Request: USER labuser
   40   2.025227   172.29.0.1 → 172.29.0.2   TCP 66 21 → 59650 [ACK] Seq=29 Ack=15 Win=65536 Len=0 TSval=684504379 TSecr=2321710062
… 26 more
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
  participant A as 2 agents (paws kxqvwd, pmtrza)
  participant F as FTP server
  A->>F: STOR <ts>-exfil-<paw>-staged.tar.gz (x2)
  F-->>A: 226
```

### References

- [MITRE ATT&CK T1048.003](https://attack.mitre.org/techniques/T1048/003/)
- [Caldera stockpile ability d754878c](https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.request.command == \"STOR\" && ftp.request.arg contains \"-exfil-\"", "min": 2, "claim": "Caldera RemoteName <yyyymmddHHMMSS>-exfil-<paw>-staged.tar.gz (2 agents)"},
  {"filter": "ftp.response.code == 226", "min": 2, "claim": "uploads complete"},
  {"filter": "ftp", "min": 10, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 66 frames (1..5000)
- PASS 'ftp.request.command == "STOR" && ftp.request.arg contains "-exfil-"' matches 2 frame(s), expected 2..∞ [claim: Caldera RemoteName <yyyymmddHHMMSS>-exfil-<paw>-staged.tar.gz (2 agents)]
- PASS 'ftp.response.code == 226' matches 2 frame(s), expected 2..∞ [claim: uploads complete]
- PASS 'ftp' matches 32 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim attack` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh attack` |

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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text

  0      0   0      0   0      0      0      0                              0
  0      0   0      0   0      0      0      0                              0
100   1006   0      0 100   1006      0 141.1k                              0
100   1006   0      0 100   1006      0 140.9k                              0
100   1006   0      0 100   1006      0 135.3k                              0
/tmp/pmtrza/staged.tar.gz
  % Total    % Received % Xferd  Average Speed  Time    Time    Time   Current
                                 Dload  Upload  Total   Spent   Left   Speed

  0      0   0      0   0      0      0      0                              0
  0      0   0      0   0      0      0      0                              0
100   1007   0      0 100   1007      0 569.4k                              0
100   1007   0      0 100   1007      0 565.8k                              0
100   1007   0      0 100   1007      0 499.9k                              0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091201.sg2_caldera_ftp_exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
