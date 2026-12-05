# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:41:09Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Ssh -p 22: the same 3 sessions on TCP 22; rule 1091219 stays silent.

| | |
|---|---|
| Mission | SSH session on non-standard TCP port 2200 (attack) vs the same SSH sessions on port 22 (benign), for a Snort 3 rule |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `1091219.sg2_ssh_nonstd` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:41:08Z |
| Frames | 124 (ether, pcap) |
| Duration | 2.367855 seconds (first packet 2026-12-05 20:41:00.944148 UTC) |
| Size | 38298 bytes |
| SHA-256 | `bef63ef0aee6e5e26e09af9652fa3178e89f5f8f121d05d8f8ddd7b2f4140948` |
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
  n0 -- "63 frames" --> n1
  n1 -- "61 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `6a:e2:63:a0:dc:67` | `generator` (`snortg2/kali-tools:20261205`) | 63 | 61 | Docker, while the lab ran |
| Server | `172.27.0.1` | `f2:77:f9:62:ba:3c` | `victim` (`snortg2/kali-tools:20261205`) | 61 | 63 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1571](https://attack.mitre.org/techniques/T1571/) | Non-Standard Port (attack.mitre.org/techniques/T1571/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1571 (adversaries use a protocol on a non-standard port, e.g. SSH on a high port) → three password-authenticated OpenSSH sessions to sshd -p 2200

## What it contains

- **Protocol:** SSH over TCP 2200 (attack) and TCP 22 (benign)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** SSH served on a non-standard port (T1571), OpenSSH server and client
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 124 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 59762 → 22 [SYN]
  p0->>p1: [4] 0.000 s SSH Client: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  p1-->>p0: [6] 0.010 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  p1-->>p0: [8] 0.010 s SSHv2 Server: Key Exchange Init
  p0->>p1: [10] 0.011 s SSHv2 Client: Key Exchange Init
  p0->>p1: [12] 0.012 s SSHv2 Client: Diffie-Hellman Key Exchange Init
  p1-->>p0: [13] 0.016 s SSHv2 Server: Diffie-Hellman Key Exchange Reply, New Keys
  p0->>p1: [15] 0.018 s SSHv2 Client: New Keys
  p0->>p1: [17] 0.058 s SSHv2 Client:
  p1-->>p0: [19] 0.059 s SSHv2 Server:
  p0->>p1: [20] 0.059 s SSHv2 Client:
  p1-->>p0: [21] 0.060 s SSHv2 Server:
  p0->>p1: [22] 0.061 s SSHv2 Client:
  p1-->>p0: [24] 0.109 s SSHv2 Server:
  p0->>p1: [25] 0.110 s SSHv2 Client:
  p1-->>p0: [27] 0.116 s SSHv2 Server:
  p1-->>p0: [29] 0.116 s SSHv2 Server:
  p0->>p1: [30] 0.116 s SSHv2 Client:
  p1-->>p0: [31] 0.116 s SSHv2 Server:
  p0->>p1: [32] 0.116 s SSHv2 Client:
  p1-->>p0: [33] 0.119 s SSHv2 Server:
  p1-->>p0: [34] 0.120 s SSHv2 Server:
  p1-->>p0: [35] 0.120 s SSHv2 Server:
  p0->>p1: [37] 0.120 s SSHv2 Client:
  p0->>p1: [38] 0.120 s SSHv2 Client:
  p0->>p1: [43] 1.126 s TCP 37134 → 22 [SYN]
  p0->>p1: [46] 1.126 s SSH Client: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  p1-->>p0: [48] 1.136 s SSHv2 Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
  p1-->>p0: [50] 1.137 s SSHv2 Server: Key Exchange Init
  p0->>p1: [52] 1.137 s SSHv2 Client: Key Exchange Init
  Note over p0,p1: 94 more frame(s) not drawn, 51 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3"]
  y-axis "frames"
  bar [22, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 22, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 26]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "SSHv2" : 67
  "TCP" : 54
  "SSH" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:124 bytes:36290
  ip                                     frames:124 bytes:36290
    tcp                                  frames:124 bytes:36290
      ssh                                frames:70 bytes:32678
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                61 21 kB          63 15 kB         124 36 kB         0.000000000         2.3679
```

Packets (first 40 of 124) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 59762 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199569371 TSecr=0 WS=1024
    2   0.000028   172.27.0.1 → 172.27.0.2   TCP 74 22 → 59762 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1271918383 TSecr=3199569371 WS=1024
    3   0.000048   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199569371 TSecr=1271918383
    4   0.000094   172.27.0.2 → 172.27.0.1   SSH 99 Client: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
    5   0.000100   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=1 Ack=34 Win=65536 Len=0 TSval=1271918383 TSecr=3199569371
    6   0.010272   172.27.0.1 → 172.27.0.2   SSHv2 99 Server: Protocol (SSH-2.0-OpenSSH_10.6p2 Debian-1)
    7   0.010316   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=34 Ack=34 Win=64512 Len=0 TSval=3199569381 TSecr=1271918393
    8   0.010455   172.27.0.1 → 172.27.0.2   SSHv2 1122 Server: Key Exchange Init
    9   0.010474   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=34 Ack=1090 Win=67584 Len=0 TSval=3199569382 TSecr=1271918394
   10   0.010711   172.27.0.2 → 172.27.0.1   SSHv2 1778 Client: Key Exchange Init
   11   0.010733   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=1090 Ack=1746 Win=69632 Len=0 TSval=1271918394 TSecr=3199569382
   12   0.012222   172.27.0.2 → 172.27.0.1   SSHv2 1298 Client: Diffie-Hellman Key Exchange Init
   13   0.015877   172.27.0.1 → 172.27.0.2   SSHv2 1726 Server: Diffie-Hellman Key Exchange Reply, New Keys
   14   0.015911   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=2978 Ack=2750 Win=71680 Len=0 TSval=3199569387 TSecr=1271918399
   15   0.018042   172.27.0.2 → 172.27.0.1   SSHv2 150 Client: New Keys
   16   0.058407   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=2750 Ack=3062 Win=72704 Len=0 TSval=1271918442 TSecr=3199569389
   17   0.058453   172.27.0.2 → 172.27.0.1   SSHv2 110 Client: 
   18   0.058464   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=2750 Ack=3106 Win=72704 Len=0 TSval=1271918442 TSecr=3199569430
   19   0.058526   172.27.0.1 → 172.27.0.2   SSHv2 110 Server: 
   20   0.058611   172.27.0.2 → 172.27.0.1   SSHv2 134 Client: 
   21   0.060123   172.27.0.1 → 172.27.0.2   SSHv2 394 Server: 
   22   0.061130   172.27.0.2 → 172.27.0.1   SSHv2 214 Client: 
   23   0.102399   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=3122 Ack=3322 Win=74752 Len=0 TSval=1271918486 TSecr=3199569432
   24   0.109386   172.27.0.1 → 172.27.0.2   SSHv2 94 Server: 
   25   0.109540   172.27.0.2 → 172.27.0.1   SSHv2 178 Client: 
   26   0.109552   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=3150 Ack=3434 Win=74752 Len=0 TSval=1271918493 TSecr=3199569481
   27   0.115765   172.27.0.1 → 172.27.0.2   SSHv2 2070 Server: 
   28   0.115793   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=3434 Ack=5154 Win=77824 Len=0 TSval=3199569487 TSecr=1271918499
   29   0.115811   172.27.0.1 → 172.27.0.2   SSHv2 110 Server: 
   30   0.115947   172.27.0.2 → 172.27.0.1   SSHv2 186 Client: 
   31   0.116247   172.27.0.1 → 172.27.0.2   SSHv2 138 Server: 
   32   0.116280   172.27.0.2 → 172.27.0.1   SSHv2 102 Client: 
   33   0.118961   172.27.0.1 → 172.27.0.2   SSHv2 158 Server: 
   34   0.120060   172.27.0.1 → 172.27.0.2   SSHv2 222 Server: 
   35   0.120106   172.27.0.1 → 172.27.0.2   SSHv2 190 Server: 
   36   0.120118   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [ACK] Seq=3590 Ack=5518 Win=80896 Len=0 TSval=3199569491 TSecr=1271918502
   37   0.120189   172.27.0.2 → 172.27.0.1   SSHv2 102 Client: 
   38   0.120197   172.27.0.2 → 172.27.0.1   SSHv2 126 Client: 
   39   0.120209   172.27.0.2 → 172.27.0.1   TCP 66 59762 → 22 [FIN, ACK] Seq=3686 Ack=5642 Win=80896 Len=0 TSval=3199569491 TSecr=1271918503
   40   0.120213   172.27.0.1 → 172.27.0.2   TCP 66 22 → 59762 [ACK] Seq=5642 Ack=3687 Win=74752 Len=0 TSval=1271918503 TSecr=3199569491
… 84 more
```

</details>

## Mechanism: SSH on a non-standard port (T1571)

**Who is who:** the `generator` service is the SSH client (OpenSSH 10.x `ssh`), the `victim` service is the SSH server (OpenSSH `sshd` listening on TCP 22 and TCP 2200). Docker assigns the addresses on each run; each trace's `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant C as Client (ssh)
  participant S as Server (sshd :2200)
  C->>S: TCP SYN to 2200
  C->>S: SSH-2.0-OpenSSH_10.x (identification string, cleartext)
  S-->>C: SSH-2.0-OpenSSH_10.x
  C->>S: KEXINIT / key exchange
  Note over C,S: everything after NEWKEYS is encrypted
```

SSH (RFC 4253 section 4.2) starts with a cleartext identification string `SSH-protoversion-softwareversion` from both sides. Running SSH on a port other than 22 (T1571) does not change those bytes, so the first client payload of a TCP flow to a non-22 port beginning `SSH-` is the protocol/port mismatch.

### In this trace

```mermaid
sequenceDiagram
  participant C as ssh -p 22
  participant S as sshd :22
  loop 3 sessions
    C->>S: SSH-2.0-… then encrypted session
  end
```

The same sessions on the standard port.

### References

- [MITRE ATT&CK T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2, Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.dstport == 22 && ssh.protocol", "min": 3, "claim": "SSH identification on standard port 22"},
  {"filter": "tcp.port == 2200", "max": 0, "claim": "no non-standard-port SSH"},
  {"filter": "tcp.port == 22", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 124 frames (1..5000)
- PASS 'tcp.dstport == 22 && ssh.protocol' matches 3 frame(s), expected 3..∞ [claim: SSH identification on standard port 22]
- PASS 'tcp.port == 2200' matches 0 frame(s), expected 0..0 [claim: no non-standard-port SSH]
- PASS 'tcp.port == 22' matches 124 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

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
| [`docker-compose.yml`](../docker-compose.yml) | `cda2141448c6886f…` | same |
| [`gen.sh`](../gen.sh) | `6c246b110c1389f9…` | same |
| [`victim.sh`](../victim.sh) | `3c89cdbddcd62d2d…` | same |

Generator output (last 15 lines of [`benign.generator.log`](benign.generator.log)):

```text
drwxr-xr-x 1 root root    4096 Dec  5 20:40 ..
-rw------- 1 root root       0 Nov 29 04:03 .pwd.lock
drwxr-xr-x 3 root root    4096 Dec  5 20:36 X11
Warning: Permanently added '172.27.0.1' (ED25519) to the list of known hosts.
PRETTY_NAME="Kali GNU/Linux Rolling"
NAME="Kali GNU/Linux"
VERSION_ID="2026.3"
VERSION="2026.3"
VERSION_CODENAME=kali-rolling
ID=kali
ID_LIKE=debian
HOME_URL="https://www.kali.org/"
SUPPORT_URL="https://forums.kali.org/"
BUG_REPORT_URL="https://bugs.kali.org/"
ANSI_COLOR="1;31"
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091219.sg2_ssh_nonstd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
