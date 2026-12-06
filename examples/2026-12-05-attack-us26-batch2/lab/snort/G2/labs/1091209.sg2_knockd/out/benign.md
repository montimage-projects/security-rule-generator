# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:00:40Z; regenerate with: cyberlab doc <lab> benign.pcap -->

6 web connections to 8000, 1 to 9000, SSH check; rule 1091209 stays silent.

| | |
|---|---|
| Mission | Port knocking with the knock client against knockd (attack) vs web/API/SSH use of the same host (benign), for a Snort 3 rule |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `1091209.sg2_knockd` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:00:39Z |
| Frames | 93 (ether, pcap) |
| Duration | 3.086519 seconds (first packet 2026-12-05 21:00:30.343303 UTC) |
| Size | 9668 bytes |
| SHA-256 | `535be344729e2616928e3cdfdf74ffede9005258e6a3d718413f041d5e4ac211` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.27.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "48 frames" --> n1
  n1 -- "45 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `4e:b9:d3:ed:fb:0b` | `generator` (`snortg2/kali-tools:20261205`) | 48 | 45 | Docker, while the lab ran |
| Server | `172.27.0.1` | `0e:c6:10:f2:d0:f3` | `victim` (`snortg2/kali-tools:20261205`) | 45 | 48 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 93 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 51076 → 8000 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.010 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.011 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [13] 0.521 s TCP 51078 → 8000 [SYN]
  p0->>p1: [16] 0.521 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.521 s TCP HTTP/1.0 200 OK
  p1-->>p0: [20] 0.521 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [25] 1.028 s TCP 51082 → 8000 [SYN]
  p0->>p1: [28] 1.028 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 1.028 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 1.028 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [37] 1.534 s TCP 51088 → 8000 [SYN]
  p0->>p1: [40] 1.534 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 1.535 s TCP HTTP/1.0 200 OK
  p1-->>p0: [44] 1.535 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [50] 2.043 s TCP 36606 → 8000 [SYN]
  p0->>p1: [53] 2.043 s HTTP GET / HTTP/1.1
  p1-->>p0: [55] 2.044 s TCP HTTP/1.0 200 OK
  p1-->>p0: [57] 2.044 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [62] 2.550 s TCP 36610 → 8000 [SYN]
  p0->>p1: [65] 2.550 s HTTP GET / HTTP/1.1
  p1-->>p0: [67] 2.550 s TCP HTTP/1.0 200 OK
  p1-->>p0: [69] 2.550 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [74] 3.057 s TCP 38194 → 9000 [SYN]
  p0->>p1: [77] 3.057 s HTTP GET / HTTP/1.1
  p1-->>p0: [79] 3.065 s TCP HTTP/1.0 200 OK
  p1-->>p0: [81] 3.065 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [87] 3.069 s TCP 43758 → 22 [SYN]
  p1-->>p0: [92] 3.086 s SSH Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  Note over p0,p1: 63 more frame(s) not drawn, 62 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3"]
  y-axis "frames"
  bar [12, 0, 12, 0, 0, 12, 0, 13, 0, 0, 12, 0, 12, 0, 0, 20]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 78
  "HTTP" : 14
  "SSH" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:93 bytes:8156
  ip                                     frames:93 bytes:8156
    tcp                                  frames:93 bytes:8156
      http                               frames:14 bytes:1498
        data-text-lines                  frames:7 bytes:483
          tcp.segments                   frames:7 bytes:483
      ssh                                frames:1 bytes:99
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                45 4383 bytes      48 3773 bytes      93 8156 bytes     0.000000000         3.0865
```

Packets (first 40 of 93) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 51076 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200738770 TSecr=0 WS=1024
    2   0.000026   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 51076 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273087782 TSecr=3200738770 WS=1024
    3   0.000042   172.27.0.2 → 172.27.0.1   TCP 66 51076 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200738770 TSecr=1273087782
    4   0.000098   172.27.0.2 → 172.27.0.1   HTTP 145 GET / HTTP/1.1 
    5   0.000104   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51076 [ACK] Seq=1 Ack=80 Win=65536 Len=0 TSval=1273087782 TSecr=3200738770
    6   0.010146   172.27.0.1 → 172.27.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.010175   172.27.0.2 → 172.27.0.1   TCP 66 51076 → 8000 [ACK] Seq=80 Ack=186 Win=64512 Len=0 TSval=3200738780 TSecr=1273087792
    8   0.010917   172.27.0.1 → 172.27.0.2   HTTP 69 HTTP/1.0 200 OK  (text/html)
    9   0.010934   172.27.0.2 → 172.27.0.1   TCP 66 51076 → 8000 [ACK] Seq=80 Ack=189 Win=64512 Len=0 TSval=3200738781 TSecr=1273087793
   10   0.010980   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51076 [FIN, ACK] Seq=189 Ack=80 Win=65536 Len=0 TSval=1273087793 TSecr=3200738781
   11   0.011015   172.27.0.2 → 172.27.0.1   TCP 66 51076 → 8000 [FIN, ACK] Seq=80 Ack=190 Win=64512 Len=0 TSval=3200738781 TSecr=1273087793
   12   0.011030   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51076 [ACK] Seq=190 Ack=81 Win=65536 Len=0 TSval=1273087793 TSecr=3200738781
   13   0.520593   172.27.0.2 → 172.27.0.1   TCP 74 51078 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200739291 TSecr=0 WS=1024
   14   0.520627   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 51078 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273088303 TSecr=3200739291 WS=1024
   15   0.520647   172.27.0.2 → 172.27.0.1   TCP 66 51078 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200739291 TSecr=1273088303
   16   0.520716   172.27.0.2 → 172.27.0.1   HTTP 145 GET / HTTP/1.1 
   17   0.520726   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51078 [ACK] Seq=1 Ack=80 Win=65536 Len=0 TSval=1273088303 TSecr=3200739291
   18   0.521354   172.27.0.1 → 172.27.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   19   0.521379   172.27.0.2 → 172.27.0.1   TCP 66 51078 → 8000 [ACK] Seq=80 Ack=186 Win=64512 Len=0 TSval=3200739292 TSecr=1273088304
   20   0.521466   172.27.0.1 → 172.27.0.2   HTTP 69 HTTP/1.0 200 OK  (text/html)
   21   0.521472   172.27.0.2 → 172.27.0.1   TCP 66 51078 → 8000 [ACK] Seq=80 Ack=189 Win=64512 Len=0 TSval=3200739292 TSecr=1273088304
   22   0.521496   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51078 [FIN, ACK] Seq=189 Ack=80 Win=65536 Len=0 TSval=1273088304 TSecr=3200739292
   23   0.521545   172.27.0.2 → 172.27.0.1   TCP 66 51078 → 8000 [FIN, ACK] Seq=80 Ack=190 Win=64512 Len=0 TSval=3200739292 TSecr=1273088304
   24   0.521562   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51078 [ACK] Seq=190 Ack=81 Win=65536 Len=0 TSval=1273088304 TSecr=3200739292
   25   1.027564   172.27.0.2 → 172.27.0.1   TCP 74 51082 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200739798 TSecr=0 WS=1024
   26   1.027587   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 51082 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273088810 TSecr=3200739798 WS=1024
   27   1.027598   172.27.0.2 → 172.27.0.1   TCP 66 51082 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200739798 TSecr=1273088810
   28   1.027626   172.27.0.2 → 172.27.0.1   HTTP 145 GET / HTTP/1.1 
   29   1.027629   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51082 [ACK] Seq=1 Ack=80 Win=65536 Len=0 TSval=1273088810 TSecr=3200739798
   30   1.028193   172.27.0.1 → 172.27.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   1.028241   172.27.0.2 → 172.27.0.1   TCP 66 51082 → 8000 [ACK] Seq=80 Ack=186 Win=64512 Len=0 TSval=3200739799 TSecr=1273088810
   32   1.028266   172.27.0.1 → 172.27.0.2   HTTP 69 HTTP/1.0 200 OK  (text/html)
   33   1.028270   172.27.0.2 → 172.27.0.1   TCP 66 51082 → 8000 [ACK] Seq=80 Ack=189 Win=64512 Len=0 TSval=3200739799 TSecr=1273088811
   34   1.028295   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51082 [FIN, ACK] Seq=189 Ack=80 Win=65536 Len=0 TSval=1273088811 TSecr=3200739799
   35   1.028318   172.27.0.2 → 172.27.0.1   TCP 66 51082 → 8000 [FIN, ACK] Seq=80 Ack=190 Win=64512 Len=0 TSval=3200739799 TSecr=1273088811
   36   1.028329   172.27.0.1 → 172.27.0.2   TCP 66 8000 → 51082 [ACK] Seq=190 Ack=81 Win=65536 Len=0 TSval=1273088811 TSecr=3200739799
   37   1.534310   172.27.0.2 → 172.27.0.1   TCP 74 51088 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200740305 TSecr=0 WS=1024
   38   1.534332   172.27.0.1 → 172.27.0.2   TCP 74 8000 → 51088 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273089317 TSecr=3200740305 WS=1024
   39   1.534343   172.27.0.2 → 172.27.0.1   TCP 66 51088 → 8000 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200740305 TSecr=1273089317
   40   1.534372   172.27.0.2 → 172.27.0.1   HTTP 145 GET / HTTP/1.1
… 53 more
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
  participant U as user (curl, nc)
  participant H as host (web :8000, API :9000, sshd)
  U->>H: 6 HTTP connections to 8000, 1 to 9000, :22 check
  H-->>U: 200 OK
```

### References

- [MITRE ATT&CK T1205.001](https://attack.mitre.org/techniques/T1205/001/)
- [knock / knockd](https://github.com/jvinet/knock)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 8000", "min": 6, "claim": "six web connections to 8000"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 9000", "min": 1, "max": 1},
  {"filter": "tcp.dstport in {7000,12345,54321,24680,13579}", "max": 0},
  {"filter": "tcp", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 93 frames (1..2000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 8000' matches 6 frame(s), expected 6..∞ [claim: six web connections to 8000]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 9000' matches 1 frame(s), expected 1..1
- PASS 'tcp.dstport in {7000,12345,54321,24680,13579}' matches 0 frame(s), expected 0..0
- PASS 'tcp' matches 93 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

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
| [`docker-compose.yml`](../docker-compose.yml) | `777a6ef923ad678a…` | same |
| [`gen.sh`](../gen.sh) | `64abccc298ff2911…` | same |
| [`victim.sh`](../victim.sh) | `4d776c92a8833f4d…` | same |

Generator output (last 2 lines of [`benign.generator.log`](benign.generator.log)):

```text
victim=172.27.0.1 mode=benign
Connection to 172.27.0.1 22 port [tcp/ssh] succeeded!
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091209.sg2_knockd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
