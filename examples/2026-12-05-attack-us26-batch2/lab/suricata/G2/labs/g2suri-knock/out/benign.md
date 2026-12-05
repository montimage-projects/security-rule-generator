# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:49Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `g2suri-knock` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:48:16Z |
| Frames | 29 (ether, pcap) |
| Duration | 36.023554 seconds (first packet 2026-12-05 20:47:19.989747 UTC) |
| Size | 2527 bytes |
| SHA-256 | `38bd87ffdde926039444075fa37dcb732dabadd641dec8abcd2c02b2c71216fa` |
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
  n0 -- "16 frames" --> n1
  n1 -- "13 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `06:7c:aa:95:2b:f2` | `generator` (`g2suri/tools:1`) | 16 | 13 | Docker, while the lab ran |
| Server | `172.27.0.1` | `b2:fc:cb:87:a5:f7` | `victim` (`g2suri/tools:1`) | 13 | 16 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) | Port Knocking (attack.mitre.org/techniques/T1205/001/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack.pcap: knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000; attack-delay.pcap: knock -d 1000

## What it contains

- **Protocol:** see docker-compose capture filter (tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack.pcap, attack-delay.pcap, benign.pcap)

### Exchange

17 of 29 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 40468 → 22 [SYN]
  p1-->>p0: [6] 0.005 s SSH Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubunt…
  p0->>p1: [7] 0.005 s TCP 40468 → 22 [RST]
  p0->>p1: [8] 6.003 s TCP 43308 → 7000 [SYN]
  p1-->>p0: [9] 6.003 s TCP 7000 → 43308 [RST, ACK]
  p0->>p1: [10] 12.006 s TCP 60988 → 22 [SYN]
  p1-->>p0: [15] 12.010 s SSH Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubu…
  p0->>p1: [16] 12.010 s TCP 60988 → 22 [RST]
  p0->>p1: [17] 18.008 s TCP 40110 → 8000 [SYN]
  p1-->>p0: [18] 18.008 s TCP 8000 → 40110 [RST, ACK]
  p0->>p1: [19] 24.010 s TCP 51206 → 80 [SYN]
  p1-->>p0: [20] 24.010 s TCP 80 → 51206 [RST, ACK]
  p0->>p1: [21] 30.013 s TCP 41286 → 9000 [SYN]
  p1-->>p0: [22] 30.013 s TCP 9000 → 41286 [RST, ACK]
  p0->>p1: [23] 36.016 s TCP 45368 → 22 [SYN]
  p1-->>p0: [28] 36.023 s SSH Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubu…
  p0->>p1: [29] 36.024 s TCP 45368 → 22 [RST]
  Note over p0,p1: 12 more frame(s) not drawn, 12 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 2 s, all directions"
  x-axis "seconds since the first frame" ["0", "2", "4", "6", "8", "10", "12", "14", "16", "18", "20", "22", "24", "26", "28", "30", "32", "34", "36"]
  y-axis "frames"
  bar [7, 0, 0, 2, 0, 0, 7, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 26
  "SSH" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:29 bytes:2039
  ip                                     frames:29 bytes:2039
    tcp                                  frames:29 bytes:2039
      ssh                                frames:3 bytes:327
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                13 963 bytes      16 1076 bytes      29 2039 bytes     0.000000000        36.0236
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 40468 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199948417 TSecr=0 WS=1024
    2   0.000014   172.27.0.1 → 172.27.0.2   TCP 74 22 → 40468 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272297429 TSecr=3199948417 WS=1024
    3   0.000027   172.27.0.2 → 172.27.0.1   TCP 66 40468 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199948417 TSecr=1272297429
    4   0.000062   172.27.0.2 → 172.27.0.1   TCP 66 40468 → 22 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199948417 TSecr=1272297429
    5   0.001785   172.27.0.1 → 172.27.0.2   TCP 66 22 → 40468 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1272297431 TSecr=3199948417
    6   0.004530   172.27.0.1 → 172.27.0.2   SSH 109 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
    7   0.004562   172.27.0.2 → 172.27.0.1   TCP 54 40468 → 22 [RST] Seq=2 Win=0 Len=0
    8   6.002630   172.27.0.2 → 172.27.0.1   TCP 74 43308 → 7000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199954419 TSecr=0 WS=1024
    9   6.002650   172.27.0.1 → 172.27.0.2   TCP 54 7000 → 43308 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   10  12.005820   172.27.0.2 → 172.27.0.1   TCP 74 60988 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199960423 TSecr=0 WS=1024
   11  12.005854   172.27.0.1 → 172.27.0.2   TCP 74 22 → 60988 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272309435 TSecr=3199960423 WS=1024
   12  12.005874   172.27.0.2 → 172.27.0.1   TCP 66 60988 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199960423 TSecr=1272309435
   13  12.005939   172.27.0.2 → 172.27.0.1   TCP 66 60988 → 22 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199960423 TSecr=1272309435
   14  12.006794   172.27.0.1 → 172.27.0.2   TCP 66 22 → 60988 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1272309436 TSecr=3199960423
   15  12.010309   172.27.0.1 → 172.27.0.2   SSH 109 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
   16  12.010339   172.27.0.2 → 172.27.0.1   TCP 54 60988 → 22 [RST] Seq=2 Win=0 Len=0
   17  18.008236   172.27.0.2 → 172.27.0.1   TCP 74 40110 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199966425 TSecr=0 WS=1024
   18  18.008252   172.27.0.1 → 172.27.0.2   TCP 54 8000 → 40110 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19  24.010334   172.27.0.2 → 172.27.0.1   TCP 74 51206 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199972427 TSecr=0 WS=1024
   20  24.010362   172.27.0.1 → 172.27.0.2   TCP 54 80 → 51206 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21  30.013009   172.27.0.2 → 172.27.0.1   TCP 74 41286 → 9000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199978430 TSecr=0 WS=1024
   22  30.013040   172.27.0.1 → 172.27.0.2   TCP 54 9000 → 41286 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23  36.015896   172.27.0.2 → 172.27.0.1   TCP 74 45368 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199984433 TSecr=0 WS=1024
   24  36.015930   172.27.0.1 → 172.27.0.2   TCP 74 22 → 45368 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272333445 TSecr=3199984433 WS=1024
   25  36.015949   172.27.0.2 → 172.27.0.1   TCP 66 45368 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199984433 TSecr=1272333445
   26  36.016029   172.27.0.2 → 172.27.0.1   TCP 66 45368 → 22 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199984433 TSecr=1272333445
   27  36.016796   172.27.0.1 → 172.27.0.2   TCP 66 22 → 45368 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1272333446 TSecr=3199984433
   28  36.023500   172.27.0.1 → 172.27.0.2   SSH 109 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
   29  36.023554   172.27.0.2 → 172.27.0.1   TCP 54 45368 → 22 [RST] Seq=2 Win=0 Len=0
```

</details>

## Mechanism: knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000, attack-delay.pcap, knock -d 1000
  V-->>G: server replies
```

Attack traces: attack.pcap: knock 7000 8000 9000, nc to 22, then the close sequence 9000 8000 7000; attack-delay.pcap: knock -d 1000.
Benign traces: benign.pcap: single connections to 22, 7000, 8000, 80, 9000 six seconds apart.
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

- [MITRE ATT&CK](https://attack.mitre.org/) — T1205.001 Port Knocking (attack.mitre.org/techniques/T1205/001/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 22", "min": 3},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)", "window": 5, "max": 1, "claim": "the knock ports are touched, never inside one 5 s window"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 29 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport == 22' matches 3 frame(s), expected 3..∞
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)' matches 3 frame(s), at most 1 in any 5 s window, expected 0..1 in 5 s [claim: the knock ports are touched, never inside one 5 s window]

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

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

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
| [`docker-compose.yml`](../docker-compose.yml) | `119421b6974e62a7…` | same |
| [`gen.sh`](../gen.sh) | `9e7cb09e02ad7d64…` | same |
| [`victim.sh`](../victim.sh) | `8bbc6f8638bff654…` | same |

Generator output (last 3 lines of [`benign.generator.log`](benign.generator.log)):

```text
Connection to victim (172.27.0.1) 22 port [tcp/ssh] succeeded!
Connection to victim (172.27.0.1) 22 port [tcp/ssh] succeeded!
Connection to victim (172.27.0.1) 22 port [tcp/ssh] succeeded!
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-knock`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
