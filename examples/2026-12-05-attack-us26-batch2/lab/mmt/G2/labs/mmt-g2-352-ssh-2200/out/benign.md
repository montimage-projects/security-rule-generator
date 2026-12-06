# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:43:04Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Ssh -p 22: the same two sessions on TCP 22; rule 352 stays silent.

| | |
|---|---|
| Mission | an SSH session on TCP 2200 instead of 22, plus the same session on 22 as benign |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `mmt-g2-352-ssh-2200` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:43:03Z |
| Frames | 83 (ether, pcap) |
| Duration | 0.425220 seconds (first packet 2026-12-05 20:42:58.482637 UTC) |
| Size | 21614 bytes |
| SHA-256 | `26ee1f55b0fe661dfe4d1ae4b1c376bbc9c1a2ddd698fc6d3596f0cec4c01761` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "42 frames" --> n1
  n1 -- "41 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `7e:c9:8a:96:ea:22` | `generator` (built from `generator-image/`) | 42 | 41 | Docker, while the lab ran |
| Server | `172.28.0.1` | `82:70:09:ae:1c:f0` | `victim` (built from `victim-image/`) | 41 | 42 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 83 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s TCP 50136 → 22 [SYN]
  p0->>p1: [4] 0.000 s SSH Client: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb1…
  p1-->>p0: [6] 0.005 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+de…
  p0->>p1: [8] 0.005 s SSHv2 Client: Key Exchange Init
  p1-->>p0: [10] 0.007 s SSHv2 Server: Key Exchange Init
  p0->>p1: [11] 0.029 s SSHv2 Client: Diffie-Hellman Key Exchange Init
  p1-->>p0: [12] 0.037 s SSHv2 Server: Diffie-Hellman Key Exchange Reply, New Keys
  p0->>p1: [14] 0.049 s SSHv2 Client: New Keys
  p0->>p1: [16] 0.090 s SSHv2 Client:
  p1-->>p0: [18] 0.090 s SSHv2 Server:
  p0->>p1: [19] 0.090 s SSHv2 Client:
  p1-->>p0: [20] 0.097 s SSHv2 Server:
  p0->>p1: [21] 0.097 s SSHv2 Client:
  p1-->>p0: [23] 0.151 s SSHv2 Server:
  p0->>p1: [24] 0.152 s SSHv2 Client:
  p1-->>p0: [26] 0.159 s SSHv2 Server:
  p1-->>p0: [28] 0.200 s SSHv2 Server:
  p0->>p1: [30] 0.200 s SSHv2 Client:
  p1-->>p0: [31] 0.201 s SSHv2 Server:
  p0->>p1: [32] 0.201 s SSHv2 Client:
  p1-->>p0: [33] 0.204 s SSHv2 Server:
  p1-->>p0: [34] 0.205 s SSHv2 Server:
  p1-->>p0: [35] 0.205 s SSHv2 Server:
  p0->>p1: [37] 0.205 s SSHv2 Client:
  p0->>p1: [38] 0.205 s SSHv2 Client:
  p0->>p1: [43] 0.212 s TCP 50142 → 22 [SYN]
  p0->>p1: [46] 0.212 s SSH Client: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb…
  p1-->>p0: [48] 0.217 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+d…
  p0->>p1: [50] 0.217 s SSHv2 Client: Key Exchange Init
  p1-->>p0: [52] 0.218 s SSHv2 Server: Key Exchange Init
  Note over p0,p1: 53 more frame(s) not drawn, 34 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.02 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.02", "0.04", "0.06", "0.08", "0.1", "0.12", "0.14", "0.16", "0.18", "0.2", "0.22", "0.24", "0.26", "0.28", "0.3", "0.32", "0.34", "0.36", "0.38", "0.4", "0.42"]
  y-axis "frames"
  bar [10, 3, 1, 0, 7, 0, 1, 4, 0, 3, 23, 0, 3, 1, 0, 7, 0, 1, 4, 0, 6, 9]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SSHv2" : 45
  "TCP" : 36
  "SSH" : 2
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:83 bytes:20262
  ip                                     frames:83 bytes:20262
    tcp                                  frames:83 bytes:20262
      ssh                                frames:47 bytes:17854
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                41 10 kB          42 9574 bytes      83 20 kB         0.000000000         0.4252
```

Packets (first 40 of 83) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   TCP 74 50136 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=706555966 TSecr=0 WS=1024
    2   0.000021   172.28.0.1 → 172.28.0.2   TCP 74 22 → 50136 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4290705630 TSecr=706555966 WS=1024
    3   0.000034   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=706555966 TSecr=4290705630
    4   0.000172   172.28.0.2 → 172.28.0.1   SSH 107 Client: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10)
    5   0.000177   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=1 Ack=42 Win=65536 Len=0 TSval=4290705630 TSecr=706555966
    6   0.005255   172.28.0.1 → 172.28.0.2   SSHv2 107 Server: Protocol (SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10)
    7   0.005279   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=42 Ack=42 Win=64512 Len=0 TSval=706555971 TSecr=4290705635
    8   0.005373   172.28.0.2 → 172.28.0.1   SSHv2 1626 Client: Key Exchange Init
    9   0.005376   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=42 Ack=1602 Win=69632 Len=0 TSval=4290705635 TSecr=706555971
   10   0.006807   172.28.0.1 → 172.28.0.2   SSHv2 1202 Server: Key Exchange Init
   11   0.028502   172.28.0.2 → 172.28.0.1   SSHv2 1274 Client: Diffie-Hellman Key Exchange Init
   12   0.036685   172.28.0.1 → 172.28.0.2   SSHv2 1630 Server: Diffie-Hellman Key Exchange Reply, New Keys
   13   0.036737   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=2810 Ack=2742 Win=71680 Len=0 TSval=706556002 TSecr=4290705666
   14   0.049028   172.28.0.2 → 172.28.0.1   SSHv2 82 Client: New Keys
   15   0.089909   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=2742 Ack=2826 Win=71680 Len=0 TSval=4290705720 TSecr=706556015
   16   0.089941   172.28.0.2 → 172.28.0.1   SSHv2 110 Client: 
   17   0.089948   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=2742 Ack=2870 Win=71680 Len=0 TSval=4290705720 TSecr=706556056
   18   0.090018   172.28.0.1 → 172.28.0.2   SSHv2 110 Server: 
   19   0.090094   172.28.0.2 → 172.28.0.1   SSHv2 134 Client: 
   20   0.096932   172.28.0.1 → 172.28.0.2   SSHv2 118 Server: 
   21   0.097248   172.28.0.2 → 172.28.0.1   SSHv2 214 Client: 
   22   0.137910   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=2838 Ack=3086 Win=74752 Len=0 TSval=4290705768 TSecr=706556063
   23   0.151370   172.28.0.1 → 172.28.0.2   SSHv2 94 Server: 
   24   0.151546   172.28.0.2 → 172.28.0.1   SSHv2 178 Client: 
   25   0.151563   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=2866 Ack=3198 Win=74752 Len=0 TSval=4290705781 TSecr=706556117
   26   0.159372   172.28.0.1 → 172.28.0.2   SSHv2 694 Server: 
   27   0.199937   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=3198 Ack=3494 Win=73728 Len=0 TSval=706556166 TSecr=4290705789
   28   0.199967   172.28.0.1 → 172.28.0.2   SSHv2 110 Server: 
   29   0.199987   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=3198 Ack=3538 Win=73728 Len=0 TSval=706556166 TSecr=4290705830
   30   0.200079   172.28.0.2 → 172.28.0.1   SSHv2 126 Client: 
   31   0.200610   172.28.0.1 → 172.28.0.2   SSHv2 138 Server: 
   32   0.200667   172.28.0.2 → 172.28.0.1   SSHv2 102 Client: 
   33   0.203522   172.28.0.1 → 172.28.0.2   SSHv2 158 Server: 
   34   0.205308   172.28.0.1 → 172.28.0.2   SSHv2 274 Server: 
   35   0.205358   172.28.0.1 → 172.28.0.2   SSHv2 138 Server: 
   36   0.205362   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [ACK] Seq=3294 Ack=3910 Win=76800 Len=0 TSval=706556171 TSecr=4290705833
   37   0.205421   172.28.0.2 → 172.28.0.1   SSHv2 102 Client: 
   38   0.205431   172.28.0.2 → 172.28.0.1   SSHv2 126 Client: 
   39   0.205439   172.28.0.2 → 172.28.0.1   TCP 66 50136 → 22 [FIN, ACK] Seq=3390 Ack=3982 Win=76800 Len=0 TSval=706556171 TSecr=4290705835
   40   0.205442   172.28.0.1 → 172.28.0.2   TCP 66 22 → 50136 [ACK] Seq=3982 Ack=3390 Win=74752 Len=0 TSval=4290705835 TSecr=706556171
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
  participant C as generator (ssh -p 22)
  participant S as victim (sshd)
  C->>S: 2 sessions on 22
```

### References

- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2 Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.port == 22 && tcp.payload contains \"SSH-2.0-\"", "min": 4, "endpoints": 2},
  {"filter": "tcp.port == 2200", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 83 frames (1..10000)
- PASS 'tcp.port == 22 && tcp.payload contains "SSH-2.0-"' matches 4 frame(s), expected 4..∞; 2 distinct source(s), expected >= 2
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
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real OpenSSH client and server
- **Server/client:** OpenSSH 9.2 (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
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

Generator output (last 9 lines of [`benign.generator.log`](benign.generator.log)):

```text
Warning: Permanently added 'victim' (ED25519) to the list of known hosts.
uid=1000(labuser) gid=1000(labuser) groups=1000(labuser)
Linux e7574852b441 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 GNU/Linux
Warning: Permanently added 'victim' (ED25519) to the list of known hosts.
total 328
drwxr-xr-x 1 root root    4096 Dec  5 20:42 .
drwxr-xr-x 1 root root    4096 Dec  5 20:42 ..
-rw------- 1 root root       0 Nov 23 00:00 .pwd.lock
-rw-r--r-- 1 root root    3040 May 25  2023 adduser.conf
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-352-ssh-2200`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
