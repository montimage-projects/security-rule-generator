# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:01:02Z; regenerate with: cyberlab doc <lab> attack.pcap -->

TCP knock: SYNs to 7000, 8000, 9000 (RST), SYN-ACK from 22, ssh session, close sequence; rule 345: 3 to 10 unanswered SYN ports then a SYN-ACK on another port within 30 s; fires.

| | |
|---|---|
| Mission | port knocking with knockd to open a hidden SSH port, plus ordinary connections and a filtered-port retry as benign |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `mmt-g2-345-knockd` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:01Z |
| Frames | 54 (ether, pcap) |
| Duration | 1.236095 second (first packet 2026-12-05 21:00:46.738117 UTC) |
| Size | 11710 bytes |
| SHA-256 | `bfe9ea7c4179f1e0a7d5837a9089d90fc254de315b3f0e09b5e04a7192355324` |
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
  n0 -- "28 frames" --> n1
  n1 -- "26 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `ca:c6:42:4f:20:c7` | `generator` (built from `generator-image/`) | 28 | 26 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `0a:39:1b:6d:6c:cb` | `victim` (built from `victim-image/`) | 26 | 28 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) | Traffic Signaling: Port Knocking (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** jvinet/knock knockd.conf example (openSSH sequence 7000,8000,9000, seq_timeout 5) and knock.c (one non-blocking connect per port) → knock, then ssh

## What it contains

- **Protocol:** TCP (knock ports 7000, 8000, 9000; SSH 22; HTTP 8080)
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 345
- **Mission scope:** TCP SYN port knocking (knockd) to open sshd, for an mmt-security rule
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

30 of 54 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 33774 → 7000 [SYN]
  p1-->>p0: [2] 0.000 s TCP 7000 → 33774 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 33916 → 8000 [SYN]
  p1-->>p0: [4] 0.000 s TCP 8000 → 33916 [RST, ACK]
  p0->>p1: [5] 0.001 s TCP 40892 → 9000 [SYN]
  p1-->>p0: [6] 0.001 s TCP 9000 → 40892 [RST, ACK]
  p0->>p1: [7] 1.026 s TCP 53494 → 22 [SYN]
  p0->>p1: [10] 1.026 s SSH Client: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb…
  p1-->>p0: [12] 1.036 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+d…
  p0->>p1: [14] 1.036 s SSHv2 Client: Key Exchange Init
  p1-->>p0: [16] 1.037 s SSHv2 Server: Key Exchange Init
  p0->>p1: [17] 1.075 s SSHv2 Client: Diffie-Hellman Key Exchange Init
  p1-->>p0: [18] 1.080 s SSHv2 Server: Diffie-Hellman Key Exchange Reply, New Keys
  p0->>p1: [20] 1.093 s SSHv2 Client: New Keys
  p0->>p1: [22] 1.134 s SSHv2 Client:
  p1-->>p0: [24] 1.135 s SSHv2 Server:
  p0->>p1: [25] 1.135 s SSHv2 Client:
  p1-->>p0: [26] 1.143 s SSHv2 Server:
  p0->>p1: [27] 1.143 s SSHv2 Client:
  p1-->>p0: [28] 1.177 s SSHv2 Server:
  p0->>p1: [29] 1.177 s SSHv2 Client:
  p1-->>p0: [30] 1.186 s SSHv2 Server:
  p1-->>p0: [32] 1.227 s SSHv2 Server:
  p0->>p1: [34] 1.227 s SSHv2 Client:
  p1-->>p0: [35] 1.227 s SSHv2 Server:
  p0->>p1: [36] 1.227 s SSHv2 Client:
  p1-->>p0: [37] 1.233 s SSHv2 Server:
  p1-->>p0: [38] 1.233 s SSHv2 Server:
  p1-->>p0: [40] 1.233 s SSHv2 Server:
  p1-->>p0: [41] 1.233 s SSHv2 Server:
  Note over p0,p1: 24 more frame(s) not drawn, 16 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2"]
  y-axis "frames"
  bar [6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 4, 7, 3, 24]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 29
  "SSHv2" : 24
  "SSH" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:54 bytes:10822
  ip                                     frames:54 bytes:10822
    tcp                                  frames:54 bytes:10822
      ssh                                frames:25 bytes:8916
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                26 5529 bytes      28 5293 bytes      54 10 kB         0.000000000         1.2361
```

Packets (first 40 of 54) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 33774 → 7000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200755165 TSecr=0 WS=1024
    2   0.000023   172.27.0.1 → 172.27.0.2   TCP 54 7000 → 33774 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000396   172.27.0.2 → 172.27.0.1   TCP 74 33916 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200755165 TSecr=0 WS=1024
    4   0.000410   172.27.0.1 → 172.27.0.2   TCP 54 8000 → 33916 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000729   172.27.0.2 → 172.27.0.1   TCP 74 40892 → 9000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200755166 TSecr=0 WS=1024
    6   0.000741   172.27.0.1 → 172.27.0.2   TCP 54 9000 → 40892 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   1.025776   172.27.0.2 → 172.27.0.1   TCP 74 53494 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200756191 TSecr=0 WS=1024
    8   1.025812   172.27.0.1 → 172.27.0.2   TCP 74 22 → 53494 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273105203 TSecr=3200756191 WS=1024
    9   1.025833   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200756191 TSecr=1273105203
   10   1.026046   172.27.0.2 → 172.27.0.1   SSH 107 Client: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10)
   11   1.026060   172.27.0.1 → 172.27.0.2   TCP 66 22 → 53494 [ACK] Seq=1 Ack=42 Win=65536 Len=0 TSval=1273105203 TSecr=3200756191
   12   1.036076   172.27.0.1 → 172.27.0.2   SSHv2 107 Server: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10)
   13   1.036100   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=42 Ack=42 Win=64512 Len=0 TSval=3200756201 TSecr=1273105213
   14   1.036421   172.27.0.2 → 172.27.0.1   SSHv2 1626 Client: Key Exchange Init
   15   1.036440   172.27.0.1 → 172.27.0.2   TCP 66 22 → 53494 [ACK] Seq=42 Ack=1602 Win=69632 Len=0 TSval=1273105214 TSecr=3200756201
   16   1.037463   172.27.0.1 → 172.27.0.2   SSHv2 1202 Server: Key Exchange Init
   17   1.074675   172.27.0.2 → 172.27.0.1   SSHv2 1274 Client: Diffie-Hellman Key Exchange Init
   18   1.080482   172.27.0.1 → 172.27.0.2   SSHv2 1630 Server: Diffie-Hellman Key Exchange Reply, New Keys
   19   1.080525   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=2810 Ack=2742 Win=71680 Len=0 TSval=3200756246 TSecr=1273105258
   20   1.092680   172.27.0.2 → 172.27.0.1   SSHv2 82 Client: New Keys
   21   1.134425   172.27.0.1 → 172.27.0.2   TCP 66 22 → 53494 [ACK] Seq=2742 Ack=2826 Win=71680 Len=0 TSval=1273105312 TSecr=3200756258
   22   1.134457   172.27.0.2 → 172.27.0.1   SSHv2 110 Client: 
   23   1.134466   172.27.0.1 → 172.27.0.2   TCP 66 22 → 53494 [ACK] Seq=2742 Ack=2870 Win=71680 Len=0 TSval=1273105312 TSecr=3200756300
   24   1.134510   172.27.0.1 → 172.27.0.2   SSHv2 110 Server: 
   25   1.134573   172.27.0.2 → 172.27.0.1   SSHv2 134 Client: 
   26   1.143042   172.27.0.1 → 172.27.0.2   SSHv2 118 Server: 
   27   1.143306   172.27.0.2 → 172.27.0.1   SSHv2 214 Client: 
   28   1.177248   172.27.0.1 → 172.27.0.2   SSHv2 94 Server: 
   29   1.177381   172.27.0.2 → 172.27.0.1   SSHv2 178 Client: 
   30   1.186315   172.27.0.1 → 172.27.0.2   SSHv2 694 Server: 
   31   1.226488   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=3198 Ack=3494 Win=73728 Len=0 TSval=3200756392 TSecr=1273105363
   32   1.226518   172.27.0.1 → 172.27.0.2   SSHv2 110 Server: 
   33   1.226538   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=3198 Ack=3538 Win=73728 Len=0 TSval=3200756392 TSecr=1273105404
   34   1.226643   172.27.0.2 → 172.27.0.1   SSHv2 126 Client: 
   35   1.227291   172.27.0.1 → 172.27.0.2   SSHv2 138 Server: 
   36   1.227421   172.27.0.2 → 172.27.0.1   SSHv2 102 Client: 
   37   1.232661   172.27.0.1 → 172.27.0.2   SSHv2 158 Server: 
   38   1.233348   172.27.0.1 → 172.27.0.2   SSHv2 118 Server: 
   39   1.233395   172.27.0.2 → 172.27.0.1   TCP 66 53494 → 22 [ACK] Seq=3294 Ack=3754 Win=73728 Len=0 TSval=3200756398 TSecr=1273105410
   40   1.233454   172.27.0.1 → 172.27.0.2   SSHv2 118 Server:
… 14 more
```

</details>

## Mechanism: Port knocking with knockd (T1205.001)

**Who is who:** the knocking client is the lab's `generator` service (knock and ssh); the hidden server is the `victim` service (knockd watching eth0, iptables dropping TCP 22, sshd). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Client (knock, ssh)
  participant S as Server (knockd + iptables + sshd)
  C->>S: SYN :7000
  S-->>C: RST
  C->>S: SYN :8000
  S-->>C: RST
  C->>S: SYN :9000
  S-->>C: RST
  Note over S: knockd inserts ACCEPT for the client on 22
  C->>S: SYN :22
  S-->>C: SYN-ACK, ssh session
```

knockd sniffs the interface and, when one source sends SYNs to the configured ports in order within seq_timeout, runs a command (here an iptables rule) that opens the hidden port for that source. The knock client opens one non-blocking TCP connect per port and closes it at once, so each knock port sees one SYN, answered by RST or nothing. A detector keys on a short run of unanswered SYNs to distinct ports followed, within seconds, by a successful handshake from the same host on another port.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator
  participant S as victim
  C->>S: SYN 7000, 8000, 9000 (RST each)
  C->>S: ssh on 22 (SYN-ACK)
  C->>S: SYN 9000, 8000, 7000 (close)
```

### References

- [T1205.001 Port Knocking](https://attack.mitre.org/techniques/T1205/001/)
- [knockd.conf example](https://github.com/jvinet/knock/blob/master/knockd.conf)
- [knock.c](https://github.com/jvinet/knock/blob/master/src/knock.c)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)", "distinct": "tcp.dstport", "min": 3, "claim": "knock sequence 7000,8000,9000 (knockd.conf)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.srcport == 22", "min": 1, "claim": "port 22 answers after the knock"},
  {"filter": "ssh.protocol", "min": 2, "endpoints": 2, "claim": "ssh session"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 54 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)' matches 6 frame(s) with 3 distinct tcp.dstport value(s), expected 3..∞ [claim: knock sequence 7000,8000,9000 (knockd.conf)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.srcport == 22' matches 1 frame(s), expected 1..∞ [claim: port 22 answers after the knock]
- PASS 'ssh.protocol' matches 2 frame(s), expected 2..∞; 2 distinct source(s), expected >= 2 [claim: ssh session]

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

- **Generator:** lab — real knockd, knock client, iptables and OpenSSH
- **Server/client:** knockd 0.8 and knock client, iptables, OpenSSH 9.2, BusyBox httpd (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim attack` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/victim.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-345-knockd-generator:latest` | `sha256:55f35af308b3` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-345-knockd-victim:latest` | `sha256:e80837a566ee` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `2f4e07df345131d2…` | same |
| [`gen.sh`](../gen.sh) | `802327b90e750b24…` | same |
| [`knockd.conf`](../knockd.conf) | `018db7d7fa318b96…` | same |
| [`victim.sh`](../victim.sh) | `aed7e8bb431422cd…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `41baaac0defca80d…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `0668b05efcb39b0a…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
hitting tcp 172.27.0.1:7000
hitting tcp 172.27.0.1:8000
hitting tcp 172.27.0.1:9000
Warning: Permanently added 'victim' (ED25519) to the list of known hosts.
uid=1000(labuser) gid=1000(labuser) groups=1000(labuser)
b81872448e26
hitting tcp 172.27.0.1:9000
hitting tcp 172.27.0.1:8000
hitting tcp 172.27.0.1:7000
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-345-knockd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
