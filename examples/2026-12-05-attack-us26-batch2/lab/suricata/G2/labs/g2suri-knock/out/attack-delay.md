# attack-delay.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:49Z; regenerate with: cyberlab doc <lab> attack-delay.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | knockd (default knockd.conf) port knock 7000,8000,9000 then ssh vs normal connections, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `g2suri-knock` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:47:12Z |
| Frames | 13 (ether, pcap) |
| Duration | 4.008221 seconds (first packet 2026-12-05 20:46:53.816033 UTC) |
| Size | 1125 bytes |
| SHA-256 | `e489c97befea635a20f0ecc4a3550384ad79c9a8dda6022f8b8212e21f5e5789` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, `g2suri/tools:1`) attacks **Victim `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n0 -- "7 frames" --> n1
  n1 -- "6 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `f2:f4:84:30:24:f6` | `generator` (`g2suri/tools:1`) | 7 | 6 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `56:6a:c0:db:6c:33` | `victim` (`g2suri/tools:1`) | 6 | 7 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

9 of 13 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 55828 → 7000 [SYN]
  p1-->>p0: [2] 0.000 s TCP 7000 → 55828 [RST, ACK]
  p0->>p1: [3] 1.001 s TCP 47990 → 8000 [SYN]
  p1-->>p0: [4] 1.001 s TCP 8000 → 47990 [RST, ACK]
  p0->>p1: [5] 2.002 s TCP 35946 → 9000 [SYN]
  p1-->>p0: [6] 2.002 s TCP 9000 → 35946 [RST, ACK]
  p0->>p1: [7] 4.004 s TCP 42662 → 22 [SYN]
  p1-->>p0: [12] 4.008 s SSH Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubun…
  p0->>p1: [13] 4.008 s TCP 42662 → 22 [RST]
  Note over p0,p1: 4 more frame(s) not drawn, 4 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 12
  "SSH" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:13 bytes:893
  ip                                     frames:13 bytes:893
    tcp                                  frames:13 bytes:893
      ssh                                frames:1 bytes:109
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                 6 411 bytes       7 482 bytes      13 893 bytes     0.000000000         4.0082
```

Packets (`tshark -n -r attack-delay.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 55828 → 7000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199922243 TSecr=0 WS=1024
    2   0.000020   172.27.0.1 → 172.27.0.2   TCP 54 7000 → 55828 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   1.000756   172.27.0.2 → 172.27.0.1   TCP 74 47990 → 8000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199923244 TSecr=0 WS=1024
    4   1.000782   172.27.0.1 → 172.27.0.2   TCP 54 8000 → 47990 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   2.001528   172.27.0.2 → 172.27.0.1   TCP 74 35946 → 9000 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199924244 TSecr=0 WS=1024
    6   2.001554   172.27.0.1 → 172.27.0.2   TCP 54 9000 → 35946 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   4.003721   172.27.0.2 → 172.27.0.1   TCP 74 42662 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3199926247 TSecr=0 WS=1024
    8   4.003744   172.27.0.1 → 172.27.0.2   TCP 74 22 → 42662 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1272275259 TSecr=3199926247 WS=1024
    9   4.003757   172.27.0.2 → 172.27.0.1   TCP 66 42662 → 22 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199926247 TSecr=1272275259
   10   4.003790   172.27.0.2 → 172.27.0.1   TCP 66 42662 → 22 [FIN, ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3199926247 TSecr=1272275259
   11   4.004502   172.27.0.1 → 172.27.0.2   TCP 66 22 → 42662 [ACK] Seq=1 Ack=2 Win=65536 Len=0 TSval=1272275260 TSecr=3199926247
   12   4.008188   172.27.0.1 → 172.27.0.2   SSH 109 Server: Protocol (SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20)
   13   4.008221   172.27.0.2 → 172.27.0.1   TCP 54 42662 → 22 [RST] Seq=2 Win=0 Len=0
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
  G->>V: attack-delay traffic
```

Real lab capture of mode attack-delay; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1205.001 Port Knocking (attack.mitre.org/techniques/T1205/001/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)", "min": 3, "claim": "knock -d 1000: three knocks 1 s apart"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)", "window": 5, "min": 3}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 13 frames (1..10000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)' matches 3 frame(s), expected 3..∞ [claim: knock -d 1000: three knocks 1 s apart]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && (tcp.dstport == 7000 || tcp.dstport == 8000 || tcp.dstport == 9000)' matches 3 frame(s), at most 3 in any 5 s window, expected 3..∞ in 5 s

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-delay"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-delay.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-delay.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack-delay`
- **Environment:** `MODE=attack-delay`, `PCAP=attack-delay`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-delay.pcap tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh attack-delay` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh attack-delay` |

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

Generator output (last 4 lines of [`attack-delay.generator.log`](attack-delay.generator.log)):

```text
hitting tcp 172.27.0.1:7000
hitting tcp 172.27.0.1:8000
hitting tcp 172.27.0.1:9000
Connection to victim (172.27.0.1) 22 port [tcp/ssh] succeeded!
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-knock`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-delay` with the copy as `<lab-dir>`. It regenerates `out/attack-delay.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
