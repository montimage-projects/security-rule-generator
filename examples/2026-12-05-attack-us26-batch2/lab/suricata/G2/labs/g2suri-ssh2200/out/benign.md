# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:55Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | OpenSSH session on non-standard port 2200 (attack) vs port 22 (benign), for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `g2suri-ssh2200` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:43:31Z |
| Frames | 89 (ether, pcap) |
| Duration | 1.347405 second (first packet 2026-12-05 20:43:25.463230 UTC) |
| Size | 24446 bytes |
| SHA-256 | `7f9a0122b72f78b09c7bb733d66759c002747a29dc16933cfae7e63eb8dd90c9` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.28.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n0 -- "46 frames" --> n1
  n1 -- "43 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `4e:f4:8f:80:5d:c2` | `generator` (`g2suri/tools:1`) | 46 | 43 | Docker, while the lab ran |
| Server | `172.28.0.1` | `2a:35:ab:19:89:dd` | `victim` (`g2suri/tools:1`) | 43 | 46 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 89 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 58908 → 22 [SYN]
  p0->>p1: [4] 0.000 s SSH Client: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubunt…
  p1-->>p0: [6] 0.007 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubu…
  p0->>p1: [8] 0.007 s SSHv2 Client: Key Exchange Init
  p1-->>p0: [10] 0.008 s SSHv2 Server: Key Exchange Init
  p0->>p1: [11] 0.035 s SSHv2 Client: Diffie-Hellman Key Exchange Init
  p1-->>p0: [12] 0.045 s SSHv2 Server: Diffie-Hellman Key Exchange Reply, New Keys
  p0->>p1: [14] 0.062 s SSHv2 Client: New Keys
  p0->>p1: [16] 0.102 s SSHv2 Client:
  p1-->>p0: [18] 0.103 s SSHv2 Server:
  p0->>p1: [19] 0.103 s SSHv2 Client:
  p1-->>p0: [20] 0.103 s SSHv2 Server:
  p0->>p1: [21] 0.103 s SSHv2 Client:
  p1-->>p0: [22] 0.104 s SSHv2 Server:
  p0->>p1: [23] 0.105 s SSHv2 Client:
  p1-->>p0: [24] 0.120 s SSHv2 Server:
  p0->>p1: [25] 0.120 s SSHv2 Client:
  p1-->>p0: [26] 0.130 s SSHv2 Server:
  p1-->>p0: [28] 0.170 s SSHv2 Server:
  p0->>p1: [30] 0.171 s SSHv2 Client:
  p1-->>p0: [31] 0.171 s SSHv2 Server:
  p0->>p1: [32] 0.171 s SSHv2 Client:
  p1-->>p0: [33] 0.175 s SSHv2 Server:
  p1-->>p0: [34] 0.175 s SSHv2 Server:
  p1-->>p0: [36] 0.179 s SSHv2 Server:
  p1-->>p0: [37] 0.179 s SSHv2 Server:
  p1-->>p0: [38] 0.179 s SSHv2 Server:
  p0->>p1: [40] 0.179 s SSHv2 Client:
  p0->>p1: [41] 0.179 s SSHv2 Client:
  p0->>p1: [46] 1.185 s TCP 58918 → 22 [SYN]
  Note over p0,p1: 59 more frame(s) not drawn, 32 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3"]
  y-axis "frames"
  bar [13, 1, 12, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 4, 12, 18]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SSHv2" : 53
  "TCP" : 34
  "SSH" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:89 bytes:22998
  ip                                     frames:89 bytes:22998
    tcp                                  frames:89 bytes:22998
      ssh                                frames:55 bytes:20722
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                43 12 kB          46 10 kB          89 22 kB         0.000000000         1.3474
```

Packets (first 40 of 89) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 58908 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706582946 TSecr=0 WS=1024
    2   0.000030   172.28.0.1 → 172.28.0.2   TCP 74 22 → 58908 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290732610 TSecr=706582946 WS=1024
    3   0.000049   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706582946 TSecr=4290732610
    4   0.000188   172.28.0.2 → 172.28.0.1   SSH 109 Client: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
    5   0.000203   172.28.0.1 → 172.28.0.2   TCP 66 22 → 58908 [ACK] Seq=1 Ack=44 Win=65536 Len=0 TSval=4290732610 TSecr=706582946
    6   0.006867   172.28.0.1 → 172.28.0.2   SSHv2 109 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
    7   0.006899   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=44 Ack=44 Win=64512 Len=0 TSval=706582953 TSecr=4290732617
    8   0.007022   172.28.0.2 → 172.28.0.1   SSHv2 1602 Client: Key Exchange Init
    9   0.007033   172.28.0.1 → 172.28.0.2   TCP 66 22 → 58908 [ACK] Seq=44 Ack=1580 Win=68608 Len=0 TSval=4290732617 TSecr=706582953
   10   0.008195   172.28.0.1 → 172.28.0.2   SSHv2 1186 Server: Key Exchange Init
   11   0.035412   172.28.0.2 → 172.28.0.1   SSHv2 1274 Client: Diffie-Hellman Key Exchange Init
   12   0.045227   172.28.0.1 → 172.28.0.2   SSHv2 1598 Server: Diffie-Hellman Key Exchange Reply, New Keys
   13   0.045265   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=2788 Ack=2696 Win=70656 Len=0 TSval=706582991 TSecr=4290732655
   14   0.061733   172.28.0.2 → 172.28.0.1   SSHv2 150 Client: New Keys
   15   0.102322   172.28.0.1 → 172.28.0.2   TCP 66 22 → 58908 [ACK] Seq=2696 Ack=2872 Win=71680 Len=0 TSval=4290732713 TSecr=706583008
   16   0.102368   172.28.0.2 → 172.28.0.1   SSHv2 110 Client: 
   17   0.102384   172.28.0.1 → 172.28.0.2   TCP 66 22 → 58908 [ACK] Seq=2696 Ack=2916 Win=71680 Len=0 TSval=4290732713 TSecr=706583049
   18   0.102520   172.28.0.1 → 172.28.0.2   SSHv2 110 Server: 
   19   0.102707   172.28.0.2 → 172.28.0.1   SSHv2 126 Client: 
   20   0.103245   172.28.0.1 → 172.28.0.2   SSHv2 330 Server: 
   21   0.103424   172.28.0.2 → 172.28.0.1   SSHv2 206 Client: 
   22   0.104025   172.28.0.1 → 172.28.0.2   SSHv2 166 Server: 
   23   0.104549   172.28.0.2 → 172.28.0.1   SSHv2 374 Client: 
   24   0.119828   172.28.0.1 → 172.28.0.2   SSHv2 94 Server: 
   25   0.120033   172.28.0.2 → 172.28.0.1   SSHv2 178 Client: 
   26   0.129823   172.28.0.1 → 172.28.0.2   SSHv2 842 Server: 
   27   0.170338   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=3536 Ack=3908 Win=76800 Len=0 TSval=706583117 TSecr=4290732740
   28   0.170362   172.28.0.1 → 172.28.0.2   SSHv2 258 Server: 
   29   0.170381   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=3536 Ack=4100 Win=79872 Len=0 TSval=706583117 TSecr=4290732781
   30   0.170560   172.28.0.2 → 172.28.0.1   SSHv2 150 Client: 
   31   0.171229   172.28.0.1 → 172.28.0.2   SSHv2 138 Server: 
   32   0.171429   172.28.0.2 → 172.28.0.1   SSHv2 102 Client: 
   33   0.174559   172.28.0.1 → 172.28.0.2   SSHv2 150 Server: 
   34   0.175268   172.28.0.1 → 172.28.0.2   SSHv2 230 Server: 
   35   0.175334   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=3656 Ack=4420 Win=79872 Len=0 TSval=706583122 TSecr=4290732785
   36   0.178608   172.28.0.1 → 172.28.0.2   SSHv2 318 Server: 
   37   0.178948   172.28.0.1 → 172.28.0.2   SSHv2 102 Server: 
   38   0.178978   172.28.0.1 → 172.28.0.2   SSHv2 154 Server: 
   39   0.178985   172.28.0.2 → 172.28.0.1   TCP 66 58908 → 22 [ACK] Seq=3656 Ack=4708 Win=79872 Len=0 TSval=706583125 TSecr=4290732789
   40   0.179016   172.28.0.2 → 172.28.0.1   SSHv2 102 Client:
… 49 more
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
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1571 Non-Standard Port (attack.mitre.org/techniques/T1571/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.dstport == 22 && tcp.payload contains \"SSH-2.0-\"", "min": 2, "claim": "client SSH banner sent to port 22"},
  {"filter": "tcp.srcport == 22 && tcp.payload contains \"SSH-2.0-OpenSSH\"", "min": 2},
  {"filter": "tcp.port == 2200", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 89 frames (1..10000)
- PASS 'tcp.dstport == 22 && tcp.payload contains "SSH-2.0-"' matches 2 frame(s), expected 2..∞ [claim: client SSH banner sent to port 22]
- PASS 'tcp.srcport == 22 && tcp.payload contains "SSH-2.0-OpenSSH"' matches 2 frame(s), expected 2..∞
- PASS 'tcp.port == 2200' matches 0 frame(s), expected 0..0

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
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
| [`docker-compose.yml`](../docker-compose.yml) | `538cdf85f22dd318…` | same |
| [`gen.sh`](../gen.sh) | `5bfdb5792f1fcaae…` | same |
| [`run-attack.log`](../run-attack.log) | `6843620f30bb8401…` | **missing** |
| [`run-benign.log`](../run-benign.log) | `db44eb11d13ea2aa…` | **missing** |
| [`victim.sh`](../victim.sh) | `4caa402e9d5ede4a…` | same |

> Some inputs changed after this trace was generated (a later request edited the lab). Restore the recorded versions before reproducing it byte for byte, or expect the differences those edits make.

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
uid=1001(user) gid=1001(user) groups=1001(user)
Linux victim 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
total 656
drwxr-xr-x 1 root root    4096 Dec  5 20:43 .
drwxr-xr-x 1 root root    4096 Dec  5 20:43 ..
-rw------- 1 root root       0 Nov 10 14:46 .pwd.lock
-rw-r--r-- 1 root root    3444 Jul  5  2023 adduser.conf
Warning: Permanently added 'victim' (ED25519) to the list of known hosts.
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
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
