# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:38Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) |
| Lab | `g2suri-ftp-exfil` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:45:53Z |
| Frames | 101 (ether, pcap) |
| Duration | 0.102850 seconds (first packet 2026-12-05 20:45:39.087621 UTC) |
| Size | 9537 bytes |
| SHA-256 | `6a1c7ff3c2866cd3e927e01436667baeb5a1e08ca9a777e066080c9d5edb4f27` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n1 -- "51 frames" --> n0
  n0 -- "50 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `c6:b7:d9:1d:6b:ad` | `generator` (`g2suri/tools:1`) | 50 | 51 | Docker, while the lab ran |
| Server | `172.27.0.1` | `e6:8b:1e:86:e2:2f` | `victim` (`g2suri/tools:1`) | 51 | 50 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1048.003](https://attack.mitre.org/techniques/T1048/003/) | Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack.pcap: the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz); attack-gpg.pcap: the same after the password-protected compress ability

## What it contains

- **Protocol:** see docker-compose capture filter (tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack.pcap, attack-gpg.pcap, benign.pcap, lookalike-archive.pcap)

### Exchange

30 of 101 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 54246 → 21 [SYN]
  p1-->>p0: [4] 0.001 s FTP Response: 220 (vsFTPd 3.0.5)
  p0->>p1: [6] 0.001 s FTP Request: USER ftpuser
  p1-->>p0: [8] 0.001 s FTP Response: 331 Please specify the password.
  p0->>p1: [9] 0.001 s FTP Request: PASS Exf1lPass!
  p1-->>p0: [10] 0.028 s FTP Response: 230 Login successful.
  p0->>p1: [11] 0.028 s FTP Request: PWD
  p1-->>p0: [12] 0.028 s FTP Response: 257 #quot;/home/ftpuser#quot; is the current directo…
  p0->>p1: [13] 0.028 s FTP Request: EPSV
  p1-->>p0: [14] 0.028 s FTP Response: 229 Entering Extended Passive Mode (#124;#124;#124;300…
  p0->>p1: [15] 0.028 s TCP 48806 → 30003 [SYN]
  p0->>p1: [18] 0.028 s FTP Request: TYPE I
  p1-->>p0: [19] 0.029 s FTP Response: 200 Switching to Binary mode.
  p0->>p1: [20] 0.029 s FTP Request: STOR notes.txt
  p1-->>p0: [21] 0.029 s FTP Response: 150 Ok to send data.
  p0->>p1: [22] 0.029 s FTP-DATA FTP Data: 14 bytes (EPASV) (TYPE I)
  p1-->>p0: [27] 0.029 s FTP Response: 226 Transfer complete.
  p0->>p1: [29] 0.029 s FTP Request: QUIT
  p1-->>p0: [30] 0.029 s FTP Response: 221 Goodbye.
  p0->>p1: [34] 0.034 s TCP 54262 → 21 [SYN]
  p1-->>p0: [37] 0.035 s FTP Response: 220 (vsFTPd 3.0.5)
  p0->>p1: [39] 0.035 s FTP Request: USER ftpuser
  p1-->>p0: [41] 0.035 s FTP Response: 331 Please specify the password.
  p0->>p1: [42] 0.035 s FTP Request: PASS Exf1lPass!
  p1-->>p0: [43] 0.065 s FTP Response: 230 Login successful.
  p0->>p1: [44] 0.065 s FTP Request: PWD
  p1-->>p0: [45] 0.065 s FTP Response: 257 #quot;/home/ftpuser#quot; is the current directo…
  p0->>p1: [46] 0.065 s FTP Request: EPSV
  p1-->>p0: [47] 0.065 s FTP Response: 229 Entering Extended Passive Mode (#124;#124;#124;300…
  p0->>p1: [48] 0.065 s TCP 48218 → 30000 [SYN]
  Note over p0,p1: 71 more frame(s) not drawn, 42 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.005 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.005", "0.01", "0.015", "0.02", "0.025", "0.03", "0.035", "0.04", "0.045", "0.05", "0.055", "0.06", "0.065", "0.07", "0.075", "0.08", "0.085", "0.09", "0.095", "0.1"]
  y-axis "frames"
  bar [9, 0, 0, 0, 0, 24, 9, 0, 0, 0, 0, 0, 11, 15, 9, 0, 0, 0, 0, 0, 24]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "FTP" : 50
  "TCP" : 48
  "FTP-DATA" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:101 bytes:7897
  ip                                     frames:101 bytes:7897
    tcp                                  frames:101 bytes:7897
      ftp                                frames:50 bytes:4380
        ftp.current-working-directory    frames:50 bytes:4380
      ftp-data                           frames:3 bytes:253
        ftp-data.setup-frame             frames:3 bytes:253
          ftp-data.setup-method          frames:3 bytes:253
            ftp-data.command             frames:3 bytes:253
(deeper layers omitted)
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                51 4311 bytes      50 3586 bytes     101 7897 bytes     0.000000000         0.1028
```

Packets (first 40 of 101) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 54246 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199847515 TSecr=0 WS=1024
    2   0.000029   172.27.0.1 → 172.27.0.2   TCP 74 21 → 54246 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272196527 TSecr=3199847515 WS=1024
    3   0.000046   172.27.0.2 → 172.27.0.1   TCP 66 54246 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199847515 TSecr=1272196527
    4   0.001084   172.27.0.1 → 172.27.0.2   FTP 86 Response: 220 (vsFTPd 3.0.5)
    5   0.001113   172.27.0.2 → 172.27.0.1   TCP 66 54246 → 21 [ACK] Seq=1 Ack=21 Win=64512 Len=0 TSval=3199847516 TSecr=1272196528
    6   0.001131   172.27.0.2 → 172.27.0.1   FTP 80 Request: USER ftpuser
    7   0.001137   172.27.0.1 → 172.27.0.2   TCP 66 21 → 54246 [ACK] Seq=21 Ack=15 Win=65536 Len=0 TSval=1272196528 TSecr=3199847516
    8   0.001168   172.27.0.1 → 172.27.0.2   FTP 100 Response: 331 Please specify the password.
    9   0.001184   172.27.0.2 → 172.27.0.1   FTP 83 Request: PASS Exf1lPass!
   10   0.027842   172.27.0.1 → 172.27.0.2   FTP 89 Response: 230 Login successful.
   11   0.028004   172.27.0.2 → 172.27.0.1   FTP 71 Request: PWD
   12   0.028025   172.27.0.1 → 172.27.0.2   FTP 112 Response: 257 "/home/ftpuser" is the current directory
   13   0.028043   172.27.0.2 → 172.27.0.1   FTP 72 Request: EPSV
   14   0.028230   172.27.0.1 → 172.27.0.2   FTP 114 Response: 229 Entering Extended Passive Mode (|||30003|)
   15   0.028382   172.27.0.2 → 172.27.0.1   TCP 74 48806 → 30003 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199847543 TSecr=0 WS=1024
   16   0.028415   172.27.0.1 → 172.27.0.2   TCP 74 30003 → 48806 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272196555 TSecr=3199847543 WS=1024
   17   0.028435   172.27.0.2 → 172.27.0.1   TCP 66 48806 → 30003 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199847543 TSecr=1272196555
   18   0.028473   172.27.0.2 → 172.27.0.1   FTP 74 Request: TYPE I
   19   0.028505   172.27.0.1 → 172.27.0.2   FTP 97 Response: 200 Switching to Binary mode.
   20   0.028541   172.27.0.2 → 172.27.0.1   FTP 82 Request: STOR notes.txt
   21   0.028707   172.27.0.1 → 172.27.0.2   FTP 88 Response: 150 Ok to send data.
   22   0.028754   172.27.0.2 → 172.27.0.1   FTP-DATA 80 FTP Data: 14 bytes (EPASV) (TYPE I)
   23   0.028763   172.27.0.1 → 172.27.0.2   TCP 66 30003 → 48806 [ACK] Seq=1 Ack=15 Win=65536 Len=0 TSval=1272196555 TSecr=3199847543
   24   0.028779   172.27.0.2 → 172.27.0.1   TCP 66 48806 → 30003 [FIN, ACK] Seq=15 Ack=1 Win=64512 Len=0 TSval=3199847543 TSecr=1272196555
   25   0.028787   172.27.0.1 → 172.27.0.2   TCP 66 30003 → 48806 [FIN, ACK] Seq=1 Ack=16 Win=65536 Len=0 TSval=1272196555 TSecr=3199847543
   26   0.028799   172.27.0.2 → 172.27.0.1   TCP 66 48806 → 30003 [ACK] Seq=16 Ack=2 Win=64512 Len=0 TSval=3199847543 TSecr=1272196555
   27   0.028808   172.27.0.1 → 172.27.0.2   FTP 90 Response: 226 Transfer complete.
   28   0.028824   172.27.0.2 → 172.27.0.1   TCP 66 54246 → 21 [ACK] Seq=67 Ack=249 Win=64512 Len=0 TSval=3199847543 TSecr=1272196555
   29   0.028897   172.27.0.2 → 172.27.0.1   FTP 72 Request: QUIT
   30   0.028908   172.27.0.1 → 172.27.0.2   FTP 80 Response: 221 Goodbye.
   31   0.028915   172.27.0.1 → 172.27.0.2   TCP 66 21 → 54246 [FIN, ACK] Seq=263 Ack=73 Win=65536 Len=0 TSval=1272196556 TSecr=3199847543
   32   0.028946   172.27.0.2 → 172.27.0.1   TCP 66 54246 → 21 [FIN, ACK] Seq=73 Ack=264 Win=64512 Len=0 TSval=3199847544 TSecr=1272196555
   33   0.028951   172.27.0.1 → 172.27.0.2   TCP 66 21 → 54246 [ACK] Seq=264 Ack=74 Win=65536 Len=0 TSval=1272196556 TSecr=3199847544
   34   0.033944   172.27.0.2 → 172.27.0.1   TCP 74 54262 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199847549 TSecr=0 WS=1024
   35   0.033961   172.27.0.1 → 172.27.0.2   TCP 74 21 → 54262 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272196561 TSecr=3199847549 WS=1024
   36   0.033972   172.27.0.2 → 172.27.0.1   TCP 66 54262 → 21 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199847549 TSecr=1272196561
   37   0.034737   172.27.0.1 → 172.27.0.2   FTP 86 Response: 220 (vsFTPd 3.0.5)
   38   0.034760   172.27.0.2 → 172.27.0.1   TCP 66 54262 → 21 [ACK] Seq=1 Ack=21 Win=64512 Len=0 TSval=3199847549 TSecr=1272196561
   39   0.034775   172.27.0.2 → 172.27.0.1   FTP 80 Request: USER ftpuser
   40   0.034778   172.27.0.1 → 172.27.0.2   TCP 66 21 → 54262 [ACK] Seq=21 Ack=15 Win=65536 Len=0 TSval=1272196561 TSecr=3199847549
… 61 more
```

</details>

## Mechanism: Caldera stockpile ability d754878c (Exfil Compressed Archive to FTP Server) run verbatim against vsftpd vs normal FTP use

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz), attack-gpg.pcap, the same after the password-protected compress ability
  V-->>G: server replies
```

Attack traces: attack.pcap: the ability's linux command verbatim (curl -T staged.tar.gz, RemoteName <ts>-exfil-<paw>-staged.tar.gz); attack-gpg.pcap: the same after the password-protected compress ability.
Benign traces: benign.pcap: upload notes.txt, download, list; lookalike-archive.pcap: a benign tar.gz backup upload.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (attack.mitre.org/techniques/T1048/003/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "ftp.request.command == \"STOR\"", "min": 1},
  {"filter": "ftp.request.command == \"RETR\"", "min": 1},
  {"filter": "ftp", "min": 1, "endpoints": 2},
  {"filter": "ftp.request.arg contains \"-exfil-\"", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 101 frames (1..10000)
- PASS 'ftp.request.command == "STOR"' matches 1 frame(s), expected 1..∞
- PASS 'ftp.request.command == "RETR"' matches 1 frame(s), expected 1..∞
- PASS 'ftp' matches 50 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'ftp.request.arg contains "-exfil-"' matches 0 frame(s), expected 0..0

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

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh benign` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh benign` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:1` | `sha256:7965b7b966f0` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `e9cd3d6f0e14c40f…` | same |
| [`gen.sh`](../gen.sh) | `1033b320064ebd4c…` | same |
| [`run-attack-gpg.log`](../run-attack-gpg.log) | `07ce92e37f679bcc…` | **missing** |
| [`run-attack.log`](../run-attack.log) | `fb0fd5c3389b1f31…` | **missing** |
| [`run-benign.log`](../run-benign.log) | `dbb3358d9daa32db…` | **missing** |
| [`victim.sh`](../victim.sh) | `bbab37b70d80b796…` | same |

> Some inputs changed after this trace was generated (a later request edited the lab). Restore the recorded versions before reproducing it byte for byte, or expect the differences those edits make.

Generator output (last 2 lines of [`benign.generator.log`](benign.generator.log)):

```text
notes.txt
public.txt
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-ftp-exfil`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
