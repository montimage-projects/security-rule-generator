# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:00:23Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Knock 7000 8000 9000 / 9000 8000 7000 / 12345 54321 24680 13579; rule 1091209 fires.

| | |
|---|---|
| Mission | Port knocking with the knock client against knockd (attack) vs web/API/SSH use of the same host (benign), for a Snort 3 rule |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `1091209.sg2_knockd` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:00:22Z |
| Frames | 27 (ether, pcap) |
| Duration | 5.025508 seconds (first packet 2026-12-05 21:00:11.203963 UTC) |
| Size | 2235 bytes |
| SHA-256 | `39489b5d9b6ad21b52d5a9240d3393b9c7ea4602096ddfe8c4a6731762ddb465` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) attacks **Victim `172.27.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "14 frames" --> n1
  n1 -- "13 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `9a:c1:21:60:3c:ed` | `generator` (`snortg2/kali-tools:20261205`) | 14 | 13 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `e2:d4:3d:8a:aa:75` | `victim` (`snortg2/kali-tools:20261205`) | 13 | 14 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) | Traffic Signaling: Port Knocking (attack.mitre.org/techniques/T1205/001/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** knockd(1) and the packaged /etc/knockd.conf sequences → knock 0.8 client hits openSSH, closeSSH and openHTTPS sequences

## What it contains

- **Protocol:** TCP (knock ports 7000/8000/9000, 12345/54321/24680/13579; SSH 22)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** TCP port knocking (T1205.001) with knockd 0.8 default sequences
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

23 of 27 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 53514 → 7000 [SYN]
  p1-->>p0: [2] 0.000 s TCP 7000 → 53514 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 53510 → 8000 [SYN]
  p1-->>p0: [4] 0.000 s TCP 8000 → 53510 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 34810 → 9000 [SYN]
  p1-->>p0: [6] 0.000 s TCP 9000 → 34810 [RST, ACK]
  p0->>p1: [7] 1.020 s TCP 39130 → 22 [SYN]
  p1-->>p0: [12] 1.031 s SSH Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  p0->>p1: [13] 1.031 s TCP 39130 → 22 [RST]
  p0->>p1: [14] 3.023 s TCP 54446 → 9000 [SYN]
  p1-->>p0: [15] 3.023 s TCP 9000 → 54446 [RST, ACK]
  p0->>p1: [16] 3.023 s TCP 44010 → 8000 [SYN]
  p1-->>p0: [17] 3.023 s TCP 8000 → 44010 [RST, ACK]
  p0->>p1: [18] 3.023 s TCP 60630 → 7000 [SYN]
  p1-->>p0: [19] 3.023 s TCP 7000 → 60630 [RST, ACK]
  p0->>p1: [20] 5.025 s TCP 56642 → 12345 [SYN]
  p1-->>p0: [21] 5.025 s TCP 12345 → 56642 [RST, ACK]
  p0->>p1: [22] 5.025 s TCP 41120 → 54321 [SYN]
  p1-->>p0: [23] 5.025 s TCP 54321 → 41120 [RST, ACK]
  p0->>p1: [24] 5.025 s TCP 52748 → 24680 [SYN]
  p1-->>p0: [25] 5.025 s TCP 24680 → 52748 [RST, ACK]
  p0->>p1: [26] 5.026 s TCP 37018 → 13579 [SYN]
  p1-->>p0: [27] 5.026 s TCP 13579 → 37018 [RST, ACK]
  Note over p0,p1: 4 more frame(s) not drawn, 4 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [6, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 26
  "SSH" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:27 bytes:1779
  ip                                     frames:27 bytes:1779
    tcp                                  frames:27 bytes:1779
      ssh                                frames:1 bytes:99
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                13 779 bytes      14 1000 bytes      27 1779 bytes     0.000000000         5.0255
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 53514 → 7000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200719631 TSecr=0 WS=1024
    2   0.000019   172.27.0.1 → 172.27.0.2   TCP 54 7000 → 53514 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000105   172.27.0.2 → 172.27.0.1   TCP 74 53510 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200719631 TSecr=0 WS=1024
    4   0.000109   172.27.0.1 → 172.27.0.2   TCP 54 8000 → 53510 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000173   172.27.0.2 → 172.27.0.1   TCP 74 34810 → 9000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200719631 TSecr=0 WS=1024
    6   0.000177   172.27.0.1 → 172.27.0.2   TCP 54 9000 → 34810 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   1.020155   172.27.0.2 → 172.27.0.1   TCP 74 39130 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200720651 TSecr=0 WS=1024
    8   1.020175   172.27.0.1 → 172.27.0.2   TCP 74 22 → 39130 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273069663 TSecr=3200720651 WS=1024
    9   1.020187   172.27.0.2 → 172.27.0.1   TCP 66 39130 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200720651 TSecr=1273069663
   10   1.020235   172.27.0.2 → 172.27.0.1   TCP 66 39130 → 22 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200720651 TSecr=1273069663
   11   1.020571   172.27.0.1 → 172.27.0.2   TCP 66 22 → 39130 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1273069664 TSecr=3200720651
   12   1.030994   172.27.0.1 → 172.27.0.2   SSH 99 Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
   13   1.031037   172.27.0.2 → 172.27.0.1   TCP 54 39130 → 22 [RST] Seq=2 Win=0 Len=0
   14   3.022605   172.27.0.2 → 172.27.0.1   TCP 74 54446 → 9000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200722653 TSecr=0 WS=1024
   15   3.022644   172.27.0.1 → 172.27.0.2   TCP 54 9000 → 54446 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   16   3.022786   172.27.0.2 → 172.27.0.1   TCP 74 44010 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200722654 TSecr=0 WS=1024
   17   3.022804   172.27.0.1 → 172.27.0.2   TCP 54 8000 → 44010 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   18   3.023030   172.27.0.2 → 172.27.0.1   TCP 74 60630 → 7000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200722654 TSecr=0 WS=1024
   19   3.023040   172.27.0.1 → 172.27.0.2   TCP 54 7000 → 60630 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   20   5.025171   172.27.0.2 → 172.27.0.1   TCP 74 56642 → 12345 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200724656 TSecr=0 WS=1024
   21   5.025199   172.27.0.1 → 172.27.0.2   TCP 54 12345 → 56642 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   22   5.025316   172.27.0.2 → 172.27.0.1   TCP 74 41120 → 54321 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200724656 TSecr=0 WS=1024
   23   5.025325   172.27.0.1 → 172.27.0.2   TCP 54 54321 → 41120 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   24   5.025412   172.27.0.2 → 172.27.0.1   TCP 74 52748 → 24680 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200724656 TSecr=0 WS=1024
   25   5.025419   172.27.0.1 → 172.27.0.2   TCP 54 24680 → 52748 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   26   5.025503   172.27.0.2 → 172.27.0.1   TCP 74 37018 → 13579 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200724656 TSecr=0 WS=1024
   27   5.025508   172.27.0.1 → 172.27.0.2   TCP 54 13579 → 37018 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
```

</details>

## Mechanism: port knocking with knockd (T1205.001)

**Who is who:** `generator` = remote operator running the knock 0.8 client, `victim` = host running knockd 0.8 (sniffs eth0) and sshd. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant K as knock client
  participant H as host (knockd + sshd)
  K->>H: SYN :7000
  H-->>K: RST (port closed)
  K->>H: SYN :8000
  K->>H: SYN :9000
  Note over H: knockd matches the sequence within 5 s and runs its command (open SSH for this IP)
  K->>H: TCP :22 (now reachable)
```

Each knock is a lone SYN to a closed port; knockd watches with libpcap and runs the configured command when one source hits the sequence in order within seq_timeout.

### In this trace

```mermaid
sequenceDiagram
  participant K as knock
  participant H as knockd host
  K->>H: 7000,8000,9000 (open), :22, 9000,8000,7000 (close), 12345,54321,24680,13579
  H-->>K: RST to each knock
```

### References

- [MITRE ATT&CK T1205.001](https://attack.mitre.org/techniques/T1205/001/)
- [knock / knockd](https://github.com/jvinet/knock)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport in {7000,8000,9000}", "min": 6, "claim": "open and close knock sequences (7000,8000,9000 and reverse)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport in {12345,54321,24680,13579}", "min": 4, "claim": "openHTTPS knock sequence"},
  {"filter": "tcp", "min": 10, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 27 frames (1..2000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport in {7000,8000,9000}' matches 6 frame(s), expected 6..∞ [claim: open and close knock sequences (7000,8000,9000 and reverse)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport in {12345,54321,24680,13579}' matches 4 frame(s), expected 4..∞ [claim: openHTTPS knock sequence]
- PASS 'tcp' matches 27 frame(s), expected 10..∞; 2 distinct source(s), expected >= 2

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
| [`docker-compose.yml`](../docker-compose.yml) | `777a6ef923ad678a…` | same |
| [`gen.sh`](../gen.sh) | `64abccc298ff2911…` | same |
| [`victim.sh`](../victim.sh) | `4d776c92a8833f4d…` | same |

Generator output (last 12 lines of [`attack.generator.log`](attack.generator.log)):

```text
victim=172.27.0.1 mode=attack
hitting tcp 172.27.0.1:7000
hitting tcp 172.27.0.1:8000
hitting tcp 172.27.0.1:9000
Connection to 172.27.0.1 22 port [tcp/ssh] succeeded!
hitting tcp 172.27.0.1:9000
hitting tcp 172.27.0.1:8000
hitting tcp 172.27.0.1:7000
hitting tcp 172.27.0.1:12345
hitting tcp 172.27.0.1:54321
hitting tcp 172.27.0.1:24680
hitting tcp 172.27.0.1:13579
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091209.sg2_knockd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
