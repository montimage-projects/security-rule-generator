# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:55Z; regenerate with: cyberlab doc <lab> attack.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign), for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `g2suri-ssh2200` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:43:18Z |
| Frames | 90 (ether, pcap) |
| Duration | 1.343208 second (first packet 2026-12-05 20:43:12.280671 UTC) |
| Size | 24528 bytes |
| SHA-256 | `7dadb7f7ace228f2cbb86b2d943a76280edc49e4cdbb9894bc3799fe7b3b7a31` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, `g2suri/tools:1`) attacks **Victim `172.28.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n0 -- "46 frames" --> n1
  n1 -- "44 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `82:a8:84:dd:66:12` | `generator` (`g2suri/tools:1`) | 46 | 44 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `de:d7:13:40:1f:fd` | `victim` (`g2suri/tools:1`) | 44 | 46 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port (attack.mitre.org/techniques/T1571/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname)

## What it contains

- **Protocol:** see docker-compose capture filter (tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign); traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack.pcap, benign.pcap)

### Exchange

30 of 90 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 33756 → 2200 [SYN]
  p0->>p1: [4] 0.000 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [6] 0.007 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [8] 0.007 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [10] 0.009 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [11] 0.025 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [12] 0.035 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [14] 0.047 s TCP 33756 → 2200 [PSH, ACK]
  p0->>p1: [16] 0.088 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [18] 0.088 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [19] 0.088 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [20] 0.089 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [21] 0.089 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [22] 0.093 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [23] 0.093 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [24] 0.106 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [25] 0.106 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [26] 0.117 s TCP 2200 → 33756 [PSH, ACK]
  p1-->>p0: [28] 0.157 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [30] 0.157 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [31] 0.157 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [32] 0.157 s TCP 33756 → 2200 [PSH, ACK]
  p1-->>p0: [33] 0.161 s TCP 2200 → 33756 [PSH, ACK]
  p1-->>p0: [34] 0.162 s TCP 2200 → 33756 [PSH, ACK]
  p1-->>p0: [36] 0.166 s TCP 2200 → 33756 [PSH, ACK]
  p1-->>p0: [37] 0.167 s TCP 2200 → 33756 [PSH, ACK]
  p1-->>p0: [39] 0.167 s TCP 2200 → 33756 [PSH, ACK]
  p0->>p1: [40] 0.167 s TCP 33756 → 2200 [PSH, ACK]
  p0->>p1: [41] 0.167 s TCP 33756 → 2200 [PSH, ACK]
  p0->>p1: [46] 1.171 s TCP 33760 → 2200 [SYN]
  Note over p0,p1: 60 more frame(s) not drawn, 32 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3"]
  y-axis "frames"
  bar [14, 9, 3, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 4, 12, 19]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 90
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:90 bytes:23064
  ip                                     frames:90 bytes:23064
    tcp                                  frames:90 bytes:23064
      data                               frames:56 bytes:20788
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                44 12 kB          46 10 kB          90 23 kB         0.000000000         1.3432
```

Packets (first 40 of 90) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 33756 → 2200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706569764 TSecr=0 WS=1024
    2   0.000015   172.28.0.1 → 172.28.0.2   TCP 74 2200 → 33756 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290719428 TSecr=706569764 WS=1024
    3   0.000027   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706569764 TSecr=4290719428
    4   0.000120   172.28.0.2 → 172.28.0.1   TCP 109 33756 → 2200 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=43 TSval=706569764 TSecr=4290719428
    5   0.000124   172.28.0.1 → 172.28.0.2   TCP 66 2200 → 33756 [ACK] Seq=1 Ack=44 Win=65536 Len=0 TSval=4290719428 TSecr=706569764
    6   0.007374   172.28.0.1 → 172.28.0.2   TCP 109 2200 → 33756 [PSH, ACK] Seq=1 Ack=44 Win=65536 Len=43 TSval=4290719435 TSecr=706569764
    7   0.007406   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=44 Ack=44 Win=64512 Len=0 TSval=706569771 TSecr=4290719435
    8   0.007487   172.28.0.2 → 172.28.0.1   TCP 1602 33756 → 2200 [PSH, ACK] Seq=44 Ack=44 Win=64512 Len=1536 TSval=706569771 TSecr=4290719435
    9   0.007492   172.28.0.1 → 172.28.0.2   TCP 66 2200 → 33756 [ACK] Seq=44 Ack=1580 Win=68608 Len=0 TSval=4290719435 TSecr=706569771
   10   0.008768   172.28.0.1 → 172.28.0.2   TCP 1186 2200 → 33756 [PSH, ACK] Seq=44 Ack=1580 Win=68608 Len=1120 TSval=4290719436 TSecr=706569771
   11   0.025200   172.28.0.2 → 172.28.0.1   TCP 1274 33756 → 2200 [PSH, ACK] Seq=1580 Ack=1164 Win=67584 Len=1208 TSval=706569789 TSecr=4290719436
   12   0.035322   172.28.0.1 → 172.28.0.2   TCP 1598 2200 → 33756 [PSH, ACK] Seq=1164 Ack=2788 Win=71680 Len=1532 TSval=4290719463 TSecr=706569789
   13   0.035367   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=2788 Ack=2696 Win=70656 Len=0 TSval=706569799 TSecr=4290719463
   14   0.047306   172.28.0.2 → 172.28.0.1   TCP 150 33756 → 2200 [PSH, ACK] Seq=2788 Ack=2696 Win=70656 Len=84 TSval=706569811 TSecr=4290719463
   15   0.087868   172.28.0.1 → 172.28.0.2   TCP 66 2200 → 33756 [ACK] Seq=2696 Ack=2872 Win=71680 Len=0 TSval=4290719516 TSecr=706569811
   16   0.087895   172.28.0.2 → 172.28.0.1   TCP 110 33756 → 2200 [PSH, ACK] Seq=2872 Ack=2696 Win=70656 Len=44 TSval=706569852 TSecr=4290719516
   17   0.087899   172.28.0.1 → 172.28.0.2   TCP 66 2200 → 33756 [ACK] Seq=2696 Ack=2916 Win=71680 Len=0 TSval=4290719516 TSecr=706569852
   18   0.088052   172.28.0.1 → 172.28.0.2   TCP 110 2200 → 33756 [PSH, ACK] Seq=2696 Ack=2916 Win=71680 Len=44 TSval=4290719516 TSecr=706569852
   19   0.088223   172.28.0.2 → 172.28.0.1   TCP 126 33756 → 2200 [PSH, ACK] Seq=2916 Ack=2740 Win=70656 Len=60 TSval=706569852 TSecr=4290719516
   20   0.089147   172.28.0.1 → 172.28.0.2   TCP 330 2200 → 33756 [PSH, ACK] Seq=2740 Ack=2976 Win=71680 Len=264 TSval=4290719517 TSecr=706569852
   21   0.089333   172.28.0.2 → 172.28.0.1   TCP 206 33756 → 2200 [PSH, ACK] Seq=2976 Ack=3004 Win=73728 Len=140 TSval=706569853 TSecr=4290719517
   22   0.092999   172.28.0.1 → 172.28.0.2   TCP 166 2200 → 33756 [PSH, ACK] Seq=3004 Ack=3116 Win=74752 Len=100 TSval=4290719521 TSecr=706569853
   23   0.093425   172.28.0.2 → 172.28.0.1   TCP 374 33756 → 2200 [PSH, ACK] Seq=3116 Ack=3104 Win=73728 Len=308 TSval=706569857 TSecr=4290719521
   24   0.105762   172.28.0.1 → 172.28.0.2   TCP 94 2200 → 33756 [PSH, ACK] Seq=3104 Ack=3424 Win=77824 Len=28 TSval=4290719533 TSecr=706569857
   25   0.105882   172.28.0.2 → 172.28.0.1   TCP 178 33756 → 2200 [PSH, ACK] Seq=3424 Ack=3132 Win=73728 Len=112 TSval=706569870 TSecr=4290719533
   26   0.116664   172.28.0.1 → 172.28.0.2   TCP 842 2200 → 33756 [PSH, ACK] Seq=3132 Ack=3536 Win=77824 Len=776 TSval=4290719544 TSecr=706569870
   27   0.156871   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=3536 Ack=3908 Win=76800 Len=0 TSval=706569921 TSecr=4290719544
   28   0.156883   172.28.0.1 → 172.28.0.2   TCP 258 2200 → 33756 [PSH, ACK] Seq=3908 Ack=3536 Win=77824 Len=192 TSval=4290719585 TSecr=706569921
   29   0.156892   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=3536 Ack=4100 Win=79872 Len=0 TSval=706569921 TSecr=4290719585
   30   0.156962   172.28.0.2 → 172.28.0.1   TCP 150 33756 → 2200 [PSH, ACK] Seq=3536 Ack=4100 Win=79872 Len=84 TSval=706569921 TSecr=4290719585
   31   0.157387   172.28.0.1 → 172.28.0.2   TCP 138 2200 → 33756 [PSH, ACK] Seq=4100 Ack=3620 Win=77824 Len=72 TSval=4290719585 TSecr=706569921
   32   0.157433   172.28.0.2 → 172.28.0.1   TCP 102 33756 → 2200 [PSH, ACK] Seq=3620 Ack=4172 Win=79872 Len=36 TSval=706569921 TSecr=4290719585
   33   0.161011   172.28.0.1 → 172.28.0.2   TCP 150 2200 → 33756 [PSH, ACK] Seq=4172 Ack=3656 Win=77824 Len=84 TSval=4290719589 TSecr=706569921
   34   0.161944   172.28.0.1 → 172.28.0.2   TCP 230 2200 → 33756 [PSH, ACK] Seq=4256 Ack=3656 Win=77824 Len=164 TSval=4290719590 TSecr=706569921
   35   0.162067   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=3656 Ack=4420 Win=79872 Len=0 TSval=706569926 TSecr=4290719589
   36   0.166375   172.28.0.1 → 172.28.0.2   TCP 318 2200 → 33756 [PSH, ACK] Seq=4420 Ack=3656 Win=77824 Len=252 TSval=4290719594 TSecr=706569926
   37   0.166575   172.28.0.1 → 172.28.0.2   TCP 102 2200 → 33756 [PSH, ACK] Seq=4672 Ack=3656 Win=77824 Len=36 TSval=4290719594 TSecr=706569926
   38   0.166590   172.28.0.2 → 172.28.0.1   TCP 66 33756 → 2200 [ACK] Seq=3656 Ack=4708 Win=79872 Len=0 TSval=706569930 TSecr=4290719594
   39   0.166616   172.28.0.1 → 172.28.0.2   TCP 154 2200 → 33756 [PSH, ACK] Seq=4708 Ack=3656 Win=77824 Len=88 TSval=4290719594 TSecr=706569930
   40   0.166634   172.28.0.2 → 172.28.0.1   TCP 102 33756 → 2200 [PSH, ACK] Seq=3656 Ack=4796 Win=79872 Len=36 TSval=706569930 TSecr=4290719594
… 50 more
```

</details>

## Mechanism: OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign)

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname)
  V-->>G: server replies
```

Attack traces: ssh client logs in to sshd listening on TCP 2200 (two sessions, key auth, runs id/uname).
Benign traces: the same ssh session on TCP 22.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1571 Non-Standard Port (attack.mitre.org/techniques/T1571/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.dstport == 2200 && tcp.payload contains \"SSH-2.0-\"", "min": 2, "claim": "client SSH banner sent to port 2200"},
  {"filter": "tcp.srcport == 2200 && tcp.payload contains \"SSH-2.0-OpenSSH\"", "min": 2, "claim": "OpenSSH server banner from port 2200"},
  {"filter": "tcp.port == 22", "max": 0, "claim": "nothing on the standard port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 90 frames (1..10000)
- PASS 'tcp.dstport == 2200 && tcp.payload contains "SSH-2.0-"' matches 2 frame(s), expected 2..∞ [claim: client SSH banner sent to port 2200]
- PASS 'tcp.srcport == 2200 && tcp.payload contains "SSH-2.0-OpenSSH"' matches 2 frame(s), expected 2..∞ [claim: OpenSSH server banner from port 2200]
- PASS 'tcp.port == 22' matches 0 frame(s), expected 0..0 [claim: nothing on the standard port]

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

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh attack` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh attack` |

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
| [`docker-compose.yml`](../docker-compose.yml) | `538cdf85f22dd318…` | same |
| [`gen.sh`](../gen.sh) | `5bfdb5792f1fcaae…` | same |
| [`run-attack.log`](../run-attack.log) | `c798d9b19b725c8e…` | **missing** |
| [`victim.sh`](../victim.sh) | `4caa402e9d5ede4a…` | same |

> Some inputs changed after this trace was generated (a later request edited the lab). Restore the recorded versions before reproducing it byte for byte, or expect the differences those edits make.

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
uid=1001(user) gid=1001(user) groups=1001(user)
Linux victim 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
total 656
drwxr-xr-x 1 root root    4096 Dec  5 20:43 .
drwxr-xr-x 1 root root    4096 Dec  5 20:43 ..
-rw------- 1 root root       0 Nov 10 14:46 .pwd.lock
-rw-r--r-- 1 root root    3444 Jul  5  2023 adduser.conf
Warning: Permanently added '[victim]:2200' (ED25519) to the list of known hosts.
uid=1001(user) gid=1001(user) groups=1001(user)
Linux victim 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
total 656
drwxr-xr-x 1 root root    4096 Dec  5 20:43 .
drwxr-xr-x 1 root root    4096 Dec  5 20:43 ..
-rw------- 1 root root       0 Nov 10 14:46 .pwd.lock
-rw-r--r-- 1 root root    3444 Jul  5  2023 adduser.conf
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-ssh2200`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
