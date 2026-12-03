# attack-connect.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:16Z; regenerate with: cyberlab doc <lab> attack-connect.pcap -->

Nmap -sT -p 1-1024: ~1024 full connect attempts; rule 1094041 (RST/ACK burst) fires.

| | |
|---|---|
| Mission | Traces of nmap scans from one host against a lab web server (raw SYN port scan, full-connect port scan, OS fingerprint) and of normal HTTP use, for Suricata rules 1094040-1094042 (Infiltration internal scan stage) |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312](https://capec.mitre.org/data/definitions/312.html) |
| Lab | `internal-scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:24:29Z |
| Frames | 2050 (ether, pcap) |
| Duration | 0.016886 seconds (first packet 2026-12-03 10:24:24.449153 UTC) |
| Size | 164048 bytes |
| SHA-256 | `67c0d26e98c0be80421371abf242c90cc06fe94b621c1598e3cc8436c18249e7` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "1026 frames" --> n1
  n1 -- "1024 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `06:a5:86:fb:36:05` | `generator` (built from `generator-image/`) | 1026 | 1024 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `c2:60:a5:ca:08:3f` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 1024 | 1026 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (https://attack.mitre.org/techniques/T1046/, fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-287](https://capec.mitre.org/data/definitions/287.html) | TCP SYN Scan |
| Attack pattern (CAPEC) | [CAPEC-301](https://capec.mitre.org/data/definitions/301.html) | TCP Connect Scan |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning |
| Attack pattern (CAPEC) | [CAPEC-312](https://capec.mitre.org/data/definitions/312.html) | Active OS Fingerprinting (capec.mitre.org, fetched 2026-12-03) |
| Other | — | CVE: none — scanning exploits no vulnerability |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap -sS (half-open SYN scan), nmap -sT (connect scan) and nmap -O (OS detection probes) against the victim, as the dataset's compromised host scans internal clients; by_src thresholds so one source scanning many ports or hosts is caught

## What it contains

- **Protocol:** raw TCP (and ICMP) on the lab network; no application dissector for the scan probes
- **Made for:** suricata-rule-generator (unattended, issue #90 CIC-IDS2017 benchmark): test_rule.sh --attack/--benign for rules 1094040, 1094041, 1094042
- **Mission scope:** TCP port scanning and OS fingerprinting by one host (nmap), for Suricata rules; one scanning source against a web server
- **Requested:** 2026-12-03: suricata-rule-generator request for issue #90 → attack.pcap, attack-connect.pcap, attack-os.pcap, benign.pcap

### Exchange

30 of 2050 frames, in order (pure TCP ACKs left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 59580 → 111 [SYN]
  p1-->>p0: [2] 0.000 s TCP 111 → 59580 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 58260 → 113 [SYN]
  p1-->>p0: [4] 0.000 s TCP 113 → 58260 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 57514 → 139 [SYN]
  p1-->>p0: [6] 0.000 s TCP 139 → 57514 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 43438 → 135 [SYN]
  p1-->>p0: [8] 0.000 s TCP 135 → 43438 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 39718 → 587 [SYN]
  p1-->>p0: [10] 0.000 s TCP 587 → 39718 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 41640 → 23 [SYN]
  p1-->>p0: [12] 0.000 s TCP 23 → 41640 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 34210 → 110 [SYN]
  p1-->>p0: [14] 0.000 s TCP 110 → 34210 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 34530 → 993 [SYN]
  p1-->>p0: [16] 0.000 s TCP 993 → 34530 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 53182 → 22 [SYN]
  p1-->>p0: [18] 0.000 s TCP 22 → 53182 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 59114 → 143 [SYN]
  p1-->>p0: [20] 0.000 s TCP 143 → 59114 [RST, ACK]
  p0->>p1: [21] 0.000 s TCP 50010 → 53 [SYN]
  p1-->>p0: [22] 0.000 s TCP 53 → 50010 [RST, ACK]
  p0->>p1: [23] 0.000 s TCP 39786 → 995 [SYN]
  p1-->>p0: [24] 0.000 s TCP 995 → 39786 [RST, ACK]
  p0->>p1: [25] 0.000 s TCP 53222 → 256 [SYN]
  p1-->>p0: [26] 0.000 s TCP 256 → 53222 [RST, ACK]
  p0->>p1: [27] 0.000 s TCP 57366 → 554 [SYN]
  p1-->>p0: [28] 0.000 s TCP 554 → 57366 [RST, ACK]
  p0->>p1: [29] 0.001 s TCP 46546 → 445 [SYN]
  p1-->>p0: [30] 0.001 s TCP 445 → 46546 [RST, ACK]
  Note over p0,p1: 2020 more frame(s) not drawn, 1 of them pure TCP ACKs
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016"]
  y-axis "frames"
  bar [61, 55, 54, 72, 55, 54, 68, 92, 183, 180, 180, 188, 176, 168, 166, 182, 116]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2050
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2050 bytes:131224
  ip                                     frames:2050 bytes:131224
    tcp                                  frames:2050 bytes:131224
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1024 55 kB        1026 75 kB        2050 131 kB        0.000000000         0.0169
```

Packets (first 40 of 2050) (`tshark -n -r attack-connect.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 59580 → 111 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
    2   0.000016   172.22.0.1 → 172.22.0.2   TCP 54 111 → 59580 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000050   172.22.0.2 → 172.22.0.1   TCP 74 58260 → 113 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
    4   0.000057   172.22.0.1 → 172.22.0.2   TCP 54 113 → 58260 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000082   172.22.0.2 → 172.22.0.1   TCP 74 57514 → 139 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
    6   0.000087   172.22.0.1 → 172.22.0.2   TCP 54 139 → 57514 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000108   172.22.0.2 → 172.22.0.1   TCP 74 43438 → 135 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
    8   0.000114   172.22.0.1 → 172.22.0.2   TCP 54 135 → 43438 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000137   172.22.0.2 → 172.22.0.1   TCP 74 39718 → 587 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
   10   0.000143   172.22.0.1 → 172.22.0.2   TCP 54 587 → 39718 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000165   172.22.0.2 → 172.22.0.1   TCP 74 41640 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
   12   0.000170   172.22.0.1 → 172.22.0.2   TCP 54 23 → 41640 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000194   172.22.0.2 → 172.22.0.1   TCP 74 34210 → 110 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
   14   0.000205   172.22.0.1 → 172.22.0.2   TCP 54 110 → 34210 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000231   172.22.0.2 → 172.22.0.1   TCP 74 34530 → 993 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
   16   0.000237   172.22.0.1 → 172.22.0.2   TCP 54 993 → 34530 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000261   172.22.0.2 → 172.22.0.1   TCP 74 53182 → 22 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509847 TSecr=0 WS=128
   18   0.000273   172.22.0.1 → 172.22.0.2   TCP 54 22 → 53182 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000299   172.22.0.2 → 172.22.0.1   TCP 74 59114 → 143 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   20   0.000305   172.22.0.1 → 172.22.0.2   TCP 54 143 → 59114 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000399   172.22.0.2 → 172.22.0.1   TCP 74 50010 → 53 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   22   0.000406   172.22.0.1 → 172.22.0.2   TCP 54 53 → 50010 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000431   172.22.0.2 → 172.22.0.1   TCP 74 39786 → 995 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   24   0.000436   172.22.0.1 → 172.22.0.2   TCP 54 995 → 39786 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25   0.000459   172.22.0.2 → 172.22.0.1   TCP 74 53222 → 256 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   26   0.000464   172.22.0.1 → 172.22.0.2   TCP 54 256 → 53222 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.000488   172.22.0.2 → 172.22.0.1   TCP 74 57366 → 554 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   28   0.000493   172.22.0.1 → 172.22.0.2   TCP 54 554 → 57366 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.000515   172.22.0.2 → 172.22.0.1   TCP 74 46546 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   30   0.000521   172.22.0.1 → 172.22.0.2   TCP 54 445 → 46546 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   31   0.000544   172.22.0.2 → 172.22.0.1   TCP 74 40062 → 21 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   32   0.000550   172.22.0.1 → 172.22.0.2   TCP 54 21 → 40062 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   33   0.000571   172.22.0.2 → 172.22.0.1   TCP 74 36052 → 199 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   34   0.000577   172.22.0.1 → 172.22.0.2   TCP 54 199 → 36052 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   35   0.000599   172.22.0.2 → 172.22.0.1   TCP 74 38034 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   36   0.000604   172.22.0.1 → 172.22.0.2   TCP 54 443 → 38034 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   37   0.000626   172.22.0.2 → 172.22.0.1   TCP 74 58992 → 25 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   38   0.000632   172.22.0.1 → 172.22.0.2   TCP 54 25 → 58992 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   39   0.000656   172.22.0.2 → 172.22.0.1   TCP 74 33346 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810509848 TSecr=0 WS=128
   40   0.000667   172.22.0.1 → 172.22.0.2   TCP 74 80 → 33346 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126846487 TSecr=2810509848 WS=128
… 2010 more
```

</details>

## Mechanism: nmap internal network scan (Infiltration)

**Who is who:** the attacker is the `generator` service, the real nmap 7.95 (a stand-in for the compromised host scanning internal clients); the victim is the `victim` service, a lab web server (nginx). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (nmap)
  participant V as Victim (nginx)
  loop ports 1-1024
    A->>V: TCP SYN (raw -sS, or full connect -sT)
    V-->>A: SYN/ACK (open) or RST/ACK (closed)
  end
  A->>V: -O OS-fingerprint probes (crafted flag combinations)
```

How it works: nmap sends a probe to each port and reads the reply to map services; -O sends crafted packets and reads how the stack answers. What a detector keys on: nmap's raw SYN probe (window 1024, a 24-byte TCP header whose only option is MSS 1460 `02 04 05 b4`) at a high rate from one source (rule 1094040); the burst of RST/ACK with sequence 0 that closed ports return (rule 1094041); and the T3 OS-detection probe with SYN+FIN+PSH+URG set, which no TCP stack sends in normal traffic (rule 1094042).

### In this trace

```mermaid
sequenceDiagram
  participant A as nmap -sT
  participant V as nginx
  loop 1024 ports
    A->>V: full connect (kernel SYN)
    V-->>A: RST/ACK (closed)
  end
```
nmap -sT -p 1-1024 (the host's own stack); rule 1094041 fires.

### References

- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scan stage of Infiltration
- [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301 TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312 Active OS Fingerprinting](https://capec.mitre.org/data/definitions/312.html)
- [nmap source](https://github.com/nmap/nmap) — nmap.h (TCP_SYN_PROBE_OPTIONS = MSS 1460), tcpip.cc (th_win = htons(1024)); [nmap OS detection](https://nmap.org/book/osdetect-methods.html) (T-series probes)
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.txt) — a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 500, "claim": "connect scan of many ports"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "min": 500, "claim": "RST/ACK from closed ports"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "window": 5, "min": 20, "claim": "rule 1094041: >=20 RST/ACK in 5 s"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2050 frames (1..20000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1024 frame(s) with 1024 distinct tcp.dstport value(s), expected 500..∞ [claim: connect scan of many ports]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 1024 frame(s), expected 500..∞ [claim: RST/ACK from closed ports]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 1024 frame(s), at most 1024 in any 5 s window, expected 20..∞ in 5 s [claim: rule 1094041: >=20 RST/ACK in 5 s]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-connect"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-connect.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-connect.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on nmap's exact probe flags, window and options and on real RST timing, which a crafted trace cannot prove against the real nmap
- **Server/client:** victim nginx:1.27-alpine; generator built from alpine:3.20 with the distro nmap (version recorded in the trace provenance)
- **Stand-ins:** none (the rules key on packet flags and options, not addresses; a horizontal sweep across many clients is detected by the same by_src rules, which the lab exercises against one captured target)
- **Command:** `cyberlab run <lab> attack-connect`
- **Environment:** `MODE=attack-connect`, `PCAP=attack-connect`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-connect.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| `cyberlab-internal-scan-generator:latest` | `sha256:79c13d06e3d3` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `d11907f276e4cd02…` | same |
| [`scan.sh`](../scan.sh) | `68e371976732b3b7…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `54faf11c25330a5a…` | same |

Generator output (last 8 lines of [`attack-connect.generator.log`](attack-connect.generator.log)):

```text
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-03 10:24 UTC
Nmap scan report for victim (172.22.0.1)
Host is up (0.000061s latency).
Not shown: 1023 closed tcp ports (conn-refused)
PORT   STATE SERVICE
80/tcp open  http

Nmap done: 1 IP address (1 host up) scanned in 0.04 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`internal-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-connect` with the copy as `<lab-dir>`. It regenerates `out/attack-connect.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
