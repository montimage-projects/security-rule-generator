# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:42:51Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Ssh -p 2200: two sessions, both banners on TCP 2200; rule 352: SSH banner with neither port 22; fires.

| | |
|---|---|
| Mission | an SSH session on TCP 2200 instead of 22, plus the same session on 22 as benign |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `mmt-g2-352-ssh-2200` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:42:50Z |
| Frames | 83 (ether, pcap) |
| Duration | 0.434666 seconds (first packet 2026-12-05 20:42:45.459048 UTC) |
| Size | 21614 bytes |
| SHA-256 | `a81597c83e550350b0deb96c1042dc966749471751a9d148ad00263e718b178a` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.27.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "42 frames" --> n1
  n1 -- "41 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `ea:85:07:aa:00:13` | `generator` (built from `generator-image/`) | 42 | 41 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `72:b9:7d:1e:8b:da` | `victim` (built from `victim-image/`) | 41 | 42 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** T1571: a protocol on a port not associated with it → OpenSSH on 2200

## What it contains

- **Protocol:** SSH over TCP 2200 (attack), TCP 22 (benign)
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 352
- **Mission scope:** SSH on a non-standard port (OpenSSH), for an mmt-security rule
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

30 of 83 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 55044 → 2200 [SYN]
  p0->>p1: [4] 0.000 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [6] 0.009 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [8] 0.010 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [10] 0.011 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [11] 0.033 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [12] 0.041 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [14] 0.053 s TCP 55044 → 2200 [PSH, ACK]
  p0->>p1: [16] 0.095 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [18] 0.095 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [19] 0.095 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [20] 0.102 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [21] 0.102 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [23] 0.156 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [24] 0.156 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [26] 0.163 s TCP 2200 → 55044 [PSH, ACK]
  p1-->>p0: [28] 0.205 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [30] 0.205 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [31] 0.205 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [32] 0.205 s TCP 55044 → 2200 [PSH, ACK]
  p1-->>p0: [33] 0.208 s TCP 2200 → 55044 [PSH, ACK]
  p1-->>p0: [34] 0.209 s TCP 2200 → 55044 [PSH, ACK]
  p1-->>p0: [35] 0.209 s TCP 2200 → 55044 [PSH, ACK]
  p0->>p1: [37] 0.209 s TCP 55044 → 2200 [PSH, ACK]
  p0->>p1: [38] 0.209 s TCP 55044 → 2200 [PSH, ACK]
  p0->>p1: [43] 0.215 s TCP 55056 → 2200 [SYN]
  p0->>p1: [46] 0.215 s TCP 55056 → 2200 [PSH, ACK]
  p1-->>p0: [48] 0.224 s TCP 2200 → 55056 [PSH, ACK]
  p0->>p1: [50] 0.224 s TCP 55056 → 2200 [PSH, ACK]
  p1-->>p0: [52] 0.225 s TCP 2200 → 55056 [PSH, ACK]
  Note over p0,p1: 53 more frame(s) not drawn, 34 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38", "0.4", "0.42"]
  y-axis "frames"
  bar [10, 1, 3, 0, 5, 2, 0, 4, 1, 0, 21, 5, 0, 4, 0, 0, 7, 0, 1, 4, 0, 15]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 83
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:83 bytes:20262
  ip                                     frames:83 bytes:20262
    tcp                                  frames:83 bytes:20262
      data                               frames:47 bytes:17854
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                41 10 kB          42 9574 bytes      83 20 kB         0.000000000         0.4347
```

Packets (first 40 of 83) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 55044 → 2200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199673886 TSecr=0 WS=1024
    2   0.000023   172.27.0.1 → 172.27.0.2   TCP 74 2200 → 55044 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272022898 TSecr=3199673886 WS=1024
    3   0.000041   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199673886 TSecr=1272022898
    4   0.000216   172.27.0.2 → 172.27.0.1   TCP 107 55044 → 2200 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=41 TSval=3199673886 TSecr=1272022898
    5   0.000227   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=1 Ack=42 Win=65536 Len=0 TSval=1272022898 TSecr=3199673886
    6   0.009381   172.27.0.1 → 172.27.0.2   TCP 107 2200 → 55044 [PSH, ACK] Seq=1 Ack=42 Win=65536 Len=41 TSval=1272022907 TSecr=3199673886
    7   0.009435   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=42 Ack=42 Win=64512 Len=0 TSval=3199673895 TSecr=1272022907
    8   0.009555   172.27.0.2 → 172.27.0.1   TCP 1626 55044 → 2200 [PSH, ACK] Seq=42 Ack=42 Win=64512 Len=1560 TSval=3199673896 TSecr=1272022907
    9   0.009564   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=42 Ack=1602 Win=69632 Len=0 TSval=1272022908 TSecr=3199673896
   10   0.011056   172.27.0.1 → 172.27.0.2   TCP 1202 2200 → 55044 [PSH, ACK] Seq=42 Ack=1602 Win=69632 Len=1136 TSval=1272022909 TSecr=3199673896
   11   0.032529   172.27.0.2 → 172.27.0.1   TCP 1274 55044 → 2200 [PSH, ACK] Seq=1602 Ack=1178 Win=67584 Len=1208 TSval=3199673919 TSecr=1272022909
   12   0.040654   172.27.0.1 → 172.27.0.2   TCP 1630 2200 → 55044 [PSH, ACK] Seq=1178 Ack=2810 Win=71680 Len=1564 TSval=1272022939 TSecr=3199673919
   13   0.040700   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=2810 Ack=2742 Win=71680 Len=0 TSval=3199673927 TSecr=1272022939
   14   0.052954   172.27.0.2 → 172.27.0.1   TCP 82 55044 → 2200 [PSH, ACK] Seq=2810 Ack=2742 Win=71680 Len=16 TSval=3199673939 TSecr=1272022939
   15   0.094492   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=2742 Ack=2826 Win=71680 Len=0 TSval=1272022993 TSecr=3199673939
   16   0.094516   172.27.0.2 → 172.27.0.1   TCP 110 55044 → 2200 [PSH, ACK] Seq=2826 Ack=2742 Win=71680 Len=44 TSval=3199673981 TSecr=1272022993
   17   0.094521   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=2742 Ack=2870 Win=71680 Len=0 TSval=1272022993 TSecr=3199673981
   18   0.094590   172.27.0.1 → 172.27.0.2   TCP 110 2200 → 55044 [PSH, ACK] Seq=2742 Ack=2870 Win=71680 Len=44 TSval=1272022993 TSecr=3199673981
   19   0.094669   172.27.0.2 → 172.27.0.1   TCP 134 55044 → 2200 [PSH, ACK] Seq=2870 Ack=2786 Win=71680 Len=68 TSval=3199673981 TSecr=1272022993
   20   0.101501   172.27.0.1 → 172.27.0.2   TCP 118 2200 → 55044 [PSH, ACK] Seq=2786 Ack=2938 Win=71680 Len=52 TSval=1272023000 TSecr=3199673981
   21   0.101887   172.27.0.2 → 172.27.0.1   TCP 214 55044 → 2200 [PSH, ACK] Seq=2938 Ack=2838 Win=71680 Len=148 TSval=3199673988 TSecr=1272023000
   22   0.143493   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=2838 Ack=3086 Win=74752 Len=0 TSval=1272023042 TSecr=3199673988
   23   0.155939   172.27.0.1 → 172.27.0.2   TCP 94 2200 → 55044 [PSH, ACK] Seq=2838 Ack=3086 Win=74752 Len=28 TSval=1272023054 TSecr=3199673988
   24   0.156067   172.27.0.2 → 172.27.0.1   TCP 178 55044 → 2200 [PSH, ACK] Seq=3086 Ack=2866 Win=71680 Len=112 TSval=3199674042 TSecr=1272023054
   25   0.156076   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=2866 Ack=3198 Win=74752 Len=0 TSval=1272023054 TSecr=3199674042
   26   0.163147   172.27.0.1 → 172.27.0.2   TCP 694 2200 → 55044 [PSH, ACK] Seq=2866 Ack=3198 Win=74752 Len=628 TSval=1272023061 TSecr=3199674042
   27   0.204506   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=3198 Ack=3494 Win=73728 Len=0 TSval=3199674091 TSecr=1272023061
   28   0.204522   172.27.0.1 → 172.27.0.2   TCP 110 2200 → 55044 [PSH, ACK] Seq=3494 Ack=3198 Win=74752 Len=44 TSval=1272023103 TSecr=3199674091
   29   0.204536   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=3198 Ack=3538 Win=73728 Len=0 TSval=3199674091 TSecr=1272023103
   30   0.204637   172.27.0.2 → 172.27.0.1   TCP 126 55044 → 2200 [PSH, ACK] Seq=3198 Ack=3538 Win=73728 Len=60 TSval=3199674091 TSecr=1272023103
   31   0.205207   172.27.0.1 → 172.27.0.2   TCP 138 2200 → 55044 [PSH, ACK] Seq=3538 Ack=3258 Win=74752 Len=72 TSval=1272023103 TSecr=3199674091
   32   0.205298   172.27.0.2 → 172.27.0.1   TCP 102 55044 → 2200 [PSH, ACK] Seq=3258 Ack=3610 Win=73728 Len=36 TSval=3199674091 TSecr=1272023103
   33   0.208342   172.27.0.1 → 172.27.0.2   TCP 158 2200 → 55044 [PSH, ACK] Seq=3610 Ack=3294 Win=74752 Len=92 TSval=1272023106 TSecr=3199674091
   34   0.208935   172.27.0.1 → 172.27.0.2   TCP 274 2200 → 55044 [PSH, ACK] Seq=3702 Ack=3294 Win=74752 Len=208 TSval=1272023107 TSecr=3199674091
   35   0.208991   172.27.0.1 → 172.27.0.2   TCP 138 2200 → 55044 [PSH, ACK] Seq=3910 Ack=3294 Win=74752 Len=72 TSval=1272023107 TSecr=3199674091
   36   0.209009   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [ACK] Seq=3294 Ack=3910 Win=76800 Len=0 TSval=3199674095 TSecr=1272023106
   37   0.209098   172.27.0.2 → 172.27.0.1   TCP 102 55044 → 2200 [PSH, ACK] Seq=3294 Ack=3982 Win=76800 Len=36 TSval=3199674095 TSecr=1272023107
   38   0.209116   172.27.0.2 → 172.27.0.1   TCP 126 55044 → 2200 [PSH, ACK] Seq=3330 Ack=3982 Win=76800 Len=60 TSval=3199674095 TSecr=1272023107
   39   0.209130   172.27.0.2 → 172.27.0.1   TCP 66 55044 → 2200 [FIN, ACK] Seq=3390 Ack=3982 Win=76800 Len=0 TSval=3199674095 TSecr=1272023107
   40   0.209130   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 55044 [ACK] Seq=3982 Ack=3390 Win=74752 Len=0 TSval=1272023107 TSecr=3199674095
… 43 more
```

</details>

## Mechanism: SSH on a non-standard port (T1571)

**Who is who:** the client is the lab's `generator` service (OpenSSH ssh with sshpass); the server is the `victim` service (OpenSSH sshd on 22 and 2200). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Client (ssh)
  participant S as Server (sshd :2200)
  S-->>C: SSH-2.0-OpenSSH_9.2p1 ...
  C->>S: SSH-2.0-OpenSSH_9.2p1 ...
  C->>S: KEXINIT, key exchange, encrypted session
```

Each SSH connection opens with a cleartext identification string "SSH-2.0-<software>" from both sides (RFC 4253 section 4.2), whatever the port. On TCP 2200 nothing else announces SSH, so a detector keys on the banner seen with neither port being 22.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (ssh -p 2200)
  participant S as victim (sshd)
  C->>S: 2 sessions on 2200, banners both ways
```

### References

- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2 Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 2200 && tcp.payload contains \"SSH-2.0-\"", "min": 4, "endpoints": 2, "claim": "client and server SSH banners on TCP 2200, two sessions"},
  {"filter": "tcp.port == 22", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 83 frames (1..10000)
- PASS 'tcp.port == 2200 && tcp.payload contains "SSH-2.0-"' matches 4 frame(s), expected 4..∞; 2 distinct source(s), expected >= 2 [claim: client and server SSH banners on TCP 2200, two sessions]
- PASS 'tcp.port == 22' matches 0 frame(s), expected 0..0

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real OpenSSH client and server
- **Server/client:** OpenSSH 9.2 (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim attack` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-352-ssh-2200-victim:latest` | `sha256:4aa3374b2cde` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-352-ssh-2200-generator:latest` | `sha256:c5f83b6003dc` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `5605a4f1b4198480…` | same |
| [`gen.sh`](../gen.sh) | `d6a1e2a9ab1098cf…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e174813c72fed726…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `cb5edcd3e66e5f12…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
Warning: Permanently added '[victim]:2200' (ED25519) to the list of known hosts.
uid=1000(labuser) gid=1000(labuser) groups=1000(labuser)
Linux 554cbc82ecc1 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 GNU/Linux
Warning: Permanently added '[victim]:2200' (ED25519) to the list of known hosts.
total 328
drwxr-xr-x 1 root root    4096 Dec  5 20:42 .
drwxr-xr-x 1 root root    4096 Dec  5 20:42 ..
-rw------- 1 root root       0 Nov 23 00:00 .pwd.lock
-rw-r--r-- 1 root root    3040 May 25  2023 adduser.conf
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-352-ssh-2200`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
