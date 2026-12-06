# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:41:37Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Ssh -p 2200: 3 SSH sessions, client and server identification strings on TCP 2200; rule 1091219: client "SSH-" banner to a port other than 22; fires.

| | |
|---|---|
| Mission | SSH session on non-standard TCP port 2200 (attack) vs the same SSH sessions on port 22 (benign), for a Snort 3 rule |
| Standards | [T1571](https://attack.mitre.org/techniques/T1571/) |
| Lab | `1091219.sg2_ssh_nonstd` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:41:36Z |
| Frames | 125 (ether, pcap) |
| Duration | 2.361188 seconds (first packet 2026-12-05 20:41:29.790382 UTC) |
| Size | 38380 bytes |
| SHA-256 | `03c19a6ab5d2b9eea8cb4b34cbdb64d50ecb5fed0a420693d91c7716df7422d9` |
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
  n0 -- "63 frames" --> n1
  n1 -- "62 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `62:ca:0b:f5:5b:1b` | `generator` (`snortg2/kali-tools:20261205`) | 63 | 62 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `fe:81:21:b4:35:b7` | `victim` (`snortg2/kali-tools:20261205`) | 62 | 63 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 125 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 33674 → 2200 [SYN]
  p0->>p1: [4] 0.000 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [6] 0.008 s TCP 2200 → 33674 [PSH, ACK]
  p1-->>p0: [8] 0.009 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [10] 0.009 s TCP 33674 → 2200 [PSH, ACK]
  p0->>p1: [12] 0.010 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [13] 0.013 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [15] 0.015 s TCP 33674 → 2200 [PSH, ACK]
  p0->>p1: [17] 0.055 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [19] 0.055 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [20] 0.055 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [21] 0.057 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [22] 0.058 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [24] 0.106 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [25] 0.107 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [27] 0.112 s TCP 2200 → 33674 [PSH, ACK]
  p1-->>p0: [29] 0.112 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [30] 0.112 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [31] 0.113 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [32] 0.113 s TCP 33674 → 2200 [PSH, ACK]
  p1-->>p0: [33] 0.115 s TCP 2200 → 33674 [PSH, ACK]
  p1-->>p0: [34] 0.116 s TCP 2200 → 33674 [PSH, ACK]
  p1-->>p0: [36] 0.116 s TCP 2200 → 33674 [PSH, ACK]
  p0->>p1: [37] 0.116 s TCP 33674 → 2200 [PSH, ACK]
  p0->>p1: [38] 0.117 s TCP 33674 → 2200 [PSH, ACK]
  p0->>p1: [43] 1.124 s TCP 33678 → 2200 [SYN]
  p0->>p1: [46] 1.124 s TCP 33678 → 2200 [PSH, ACK]
  p1-->>p0: [48] 1.135 s TCP 2200 → 33678 [PSH, ACK]
  p1-->>p0: [50] 1.135 s TCP 2200 → 33678 [PSH, ACK]
  p0->>p1: [52] 1.135 s TCP 33678 → 2200 [PSH, ACK]
  Note over p0,p1: 95 more frame(s) not drawn, 51 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3"]
  y-axis "frames"
  bar [23, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 22, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 27]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 125
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:125 bytes:36356
  ip                                     frames:125 bytes:36356
    tcp                                  frames:125 bytes:36356
      data                               frames:71 bytes:32744
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                62 21 kB          63 15 kB         125 36 kB         0.000000000         2.3612
```

Packets (first 40 of 125) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 33674 → 2200 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199598217 TSecr=0 WS=1024
    2   0.000025   172.27.0.1 → 172.27.0.2   TCP 74 2200 → 33674 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1271947229 TSecr=3199598217 WS=1024
    3   0.000041   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199598217 TSecr=1271947229
    4   0.000087   172.27.0.2 → 172.27.0.1   TCP 99 33674 → 2200 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=33 TSval=3199598217 TSecr=1271947229
    5   0.000093   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=1 Ack=34 Win=65536 Len=0 TSval=1271947229 TSecr=3199598217
    6   0.008458   172.27.0.1 → 172.27.0.2   TCP 99 2200 → 33674 [PSH, ACK] Seq=1 Ack=34 Win=65536 Len=33 TSval=1271947238 TSecr=3199598217
    7   0.008475   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=34 Ack=34 Win=64512 Len=0 TSval=3199598226 TSecr=1271947238
    8   0.008525   172.27.0.1 → 172.27.0.2   TCP 1122 2200 → 33674 [PSH, ACK] Seq=34 Ack=34 Win=65536 Len=1056 TSval=1271947238 TSecr=3199598226
    9   0.008529   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=34 Ack=1090 Win=67584 Len=0 TSval=3199598226 TSecr=1271947238
   10   0.008798   172.27.0.2 → 172.27.0.1   TCP 1778 33674 → 2200 [PSH, ACK] Seq=34 Ack=1090 Win=67584 Len=1712 TSval=3199598226 TSecr=1271947238
   11   0.008817   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=1090 Ack=1746 Win=69632 Len=0 TSval=1271947238 TSecr=3199598226
   12   0.010329   172.27.0.2 → 172.27.0.1   TCP 1298 33674 → 2200 [PSH, ACK] Seq=1746 Ack=1090 Win=67584 Len=1232 TSval=3199598228 TSecr=1271947238
   13   0.012576   172.27.0.1 → 172.27.0.2   TCP 1726 2200 → 33674 [PSH, ACK] Seq=1090 Ack=2978 Win=72704 Len=1660 TSval=1271947242 TSecr=3199598228
   14   0.012581   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=2978 Ack=2750 Win=71680 Len=0 TSval=3199598230 TSecr=1271947242
   15   0.014747   172.27.0.2 → 172.27.0.1   TCP 150 33674 → 2200 [PSH, ACK] Seq=2978 Ack=2750 Win=71680 Len=84 TSval=3199598232 TSecr=1271947242
   16   0.055172   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=2750 Ack=3062 Win=72704 Len=0 TSval=1271947285 TSecr=3199598232
   17   0.055222   172.27.0.2 → 172.27.0.1   TCP 110 33674 → 2200 [PSH, ACK] Seq=3062 Ack=2750 Win=71680 Len=44 TSval=3199598273 TSecr=1271947285
   18   0.055233   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=2750 Ack=3106 Win=72704 Len=0 TSval=1271947285 TSecr=3199598273
   19   0.055371   172.27.0.1 → 172.27.0.2   TCP 110 2200 → 33674 [PSH, ACK] Seq=2750 Ack=3106 Win=72704 Len=44 TSval=1271947285 TSecr=3199598273
   20   0.055433   172.27.0.2 → 172.27.0.1   TCP 134 33674 → 2200 [PSH, ACK] Seq=3106 Ack=2794 Win=71680 Len=68 TSval=3199598273 TSecr=1271947285
   21   0.056968   172.27.0.1 → 172.27.0.2   TCP 394 2200 → 33674 [PSH, ACK] Seq=2794 Ack=3174 Win=72704 Len=328 TSval=1271947286 TSecr=3199598273
   22   0.058403   172.27.0.2 → 172.27.0.1   TCP 214 33674 → 2200 [PSH, ACK] Seq=3174 Ack=3122 Win=74752 Len=148 TSval=3199598276 TSecr=1271947286
   23   0.099167   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=3122 Ack=3322 Win=74752 Len=0 TSval=1271947329 TSecr=3199598276
   24   0.106423   172.27.0.1 → 172.27.0.2   TCP 94 2200 → 33674 [PSH, ACK] Seq=3122 Ack=3322 Win=74752 Len=28 TSval=1271947336 TSecr=3199598276
   25   0.106709   172.27.0.2 → 172.27.0.1   TCP 178 33674 → 2200 [PSH, ACK] Seq=3322 Ack=3150 Win=74752 Len=112 TSval=3199598324 TSecr=1271947336
   26   0.106729   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=3150 Ack=3434 Win=74752 Len=0 TSval=1271947336 TSecr=3199598324
   27   0.111916   172.27.0.1 → 172.27.0.2   TCP 2070 2200 → 33674 [PSH, ACK] Seq=3150 Ack=3434 Win=74752 Len=2004 TSval=1271947341 TSecr=3199598324
   28   0.111947   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=3434 Ack=5154 Win=77824 Len=0 TSval=3199598329 TSecr=1271947341
   29   0.111965   172.27.0.1 → 172.27.0.2   TCP 110 2200 → 33674 [PSH, ACK] Seq=5154 Ack=3434 Win=74752 Len=44 TSval=1271947341 TSecr=3199598329
   30   0.112183   172.27.0.2 → 172.27.0.1   TCP 186 33674 → 2200 [PSH, ACK] Seq=3434 Ack=5198 Win=77824 Len=120 TSval=3199598330 TSecr=1271947341
   31   0.112826   172.27.0.1 → 172.27.0.2   TCP 138 2200 → 33674 [PSH, ACK] Seq=5198 Ack=3554 Win=74752 Len=72 TSval=1271947342 TSecr=3199598330
   32   0.112924   172.27.0.2 → 172.27.0.1   TCP 102 33674 → 2200 [PSH, ACK] Seq=3554 Ack=5270 Win=77824 Len=36 TSval=3199598330 TSecr=1271947342
   33   0.115429   172.27.0.1 → 172.27.0.2   TCP 158 2200 → 33674 [PSH, ACK] Seq=5270 Ack=3590 Win=74752 Len=92 TSval=1271947345 TSecr=3199598330
   34   0.116362   172.27.0.1 → 172.27.0.2   TCP 222 2200 → 33674 [PSH, ACK] Seq=5362 Ack=3590 Win=74752 Len=156 TSval=1271947346 TSecr=3199598330
   35   0.116408   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [ACK] Seq=3590 Ack=5518 Win=80896 Len=0 TSval=3199598334 TSecr=1271947345
   36   0.116426   172.27.0.1 → 172.27.0.2   TCP 190 2200 → 33674 [PSH, ACK] Seq=5518 Ack=3590 Win=74752 Len=124 TSval=1271947346 TSecr=3199598334
   37   0.116485   172.27.0.2 → 172.27.0.1   TCP 102 33674 → 2200 [PSH, ACK] Seq=3590 Ack=5642 Win=80896 Len=36 TSval=3199598334 TSecr=1271947346
   38   0.116502   172.27.0.2 → 172.27.0.1   TCP 126 33674 → 2200 [PSH, ACK] Seq=3626 Ack=5642 Win=80896 Len=60 TSval=3199598334 TSecr=1271947346
   39   0.116509   172.27.0.1 → 172.27.0.2   TCP 66 2200 → 33674 [ACK] Seq=5642 Ack=3686 Win=74752 Len=0 TSval=1271947346 TSecr=3199598334
   40   0.116522   172.27.0.2 → 172.27.0.1   TCP 66 33674 → 2200 [FIN, ACK] Seq=3686 Ack=5642 Win=80896 Len=0 TSval=3199598334 TSecr=1271947346
… 85 more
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
  participant C as ssh -p 2200
  participant S as sshd :2200
  loop 3 sessions
    C->>S: SSH-2.0-… then encrypted session (id, ls, cat)
  end
```

Three password sessions to TCP 2200.

### References

- [MITRE ATT&CK T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/)
- [RFC 4253 section 4.2, Protocol Version Exchange](https://www.rfc-editor.org/rfc/rfc4253#section-4.2)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.dstport == 2200 && tcp.payload[0:4] == 53:53:48:2d", "min": 3, "claim": "client SSH identification string sent to TCP 2200 (3 sessions)"},
  {"filter": "tcp.srcport == 2200 && tcp.payload[0:4] == 53:53:48:2d", "min": 3, "claim": "server SSH identification string from TCP 2200"},
  {"filter": "tcp.port == 22", "max": 0, "claim": "nothing on the standard port"},
  {"filter": "tcp.port == 2200", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 125 frames (1..5000)
- PASS 'tcp.dstport == 2200 && tcp.payload[0:4] == 53:53:48:2d' matches 3 frame(s), expected 3..∞ [claim: client SSH identification string sent to TCP 2200 (3 sessions)]
- PASS 'tcp.srcport == 2200 && tcp.payload[0:4] == 53:53:48:2d' matches 3 frame(s), expected 3..∞ [claim: server SSH identification string from TCP 2200]
- PASS 'tcp.port == 22' matches 0 frame(s), expected 0..0 [claim: nothing on the standard port]
- PASS 'tcp.port == 2200' matches 125 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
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
| [`docker-compose.yml`](../docker-compose.yml) | `cda2141448c6886f…` | same |
| [`gen.sh`](../gen.sh) | `6c246b110c1389f9…` | same |
| [`victim.sh`](../victim.sh) | `3c89cdbddcd62d2d…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
drwxr-xr-x 1 root root    4096 Dec  5 20:41 ..
-rw------- 1 root root       0 Nov 29 04:03 .pwd.lock
drwxr-xr-x 3 root root    4096 Dec  5 20:36 X11
Warning: Permanently added '[172.27.0.1]:2200' (ED25519) to the list of known hosts.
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
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
