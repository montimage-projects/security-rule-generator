# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:16Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Nmap -sS -p 1-1024: ~1024 raw SYNs (window 1024, MSS-only option) to distinct ports, RST/ACK back from closed ports; rules 1094040 (nmap SYN scan) and 1094041 (closed-port RST burst) fire.

| | |
|---|---|
| Mission | Traces of nmap scans from one host against a lab web server (raw SYN port scan, full-connect port scan, OS fingerprint) and of normal HTTP use, for Suricata rules 1094040-1094042 (Infiltration internal scan stage) |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312](https://capec.mitre.org/data/definitions/312.html) |
| Lab | `internal-scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:24:14Z |
| Frames | 2049 (ether, pcap) |
| Duration | 0.007823 seconds (first packet 2026-12-03 10:24:09.398766 UTC) |
| Size | 147554 bytes |
| SHA-256 | `f6a96376a419b62a20806310324c387831869371cef12e740d005ef0e00ee60b` |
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
  n0 -- "1025 frames" --> n1
  n1 -- "1024 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `ba:cc:81:53:f7:ba` | `generator` (built from `generator-image/`) | 1025 | 1024 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `92:55:1c:64:0b:12` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 1024 | 1025 | Docker, while the lab ran |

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

30 of 2049 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 47208 → 139 [SYN]
  p1-->>p0: [2] 0.000 s TCP 139 → 47208 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 47208 → 995 [SYN]
  p1-->>p0: [4] 0.000 s TCP 995 → 47208 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 47208 → 80 [SYN]
  p1-->>p0: [6] 0.000 s TCP 80 → 47208 [SYN, ACK]
  p0->>p1: [7] 0.000 s TCP 47208 → 80 [RST]
  p0->>p1: [8] 0.000 s TCP 47208 → 21 [SYN]
  p1-->>p0: [9] 0.000 s TCP 21 → 47208 [RST, ACK]
  p0->>p1: [10] 0.000 s TCP 47208 → 587 [SYN]
  p1-->>p0: [11] 0.000 s TCP 587 → 47208 [RST, ACK]
  p0->>p1: [12] 0.000 s TCP 47208 → 22 [SYN]
  p1-->>p0: [13] 0.000 s TCP 22 → 47208 [RST, ACK]
  p0->>p1: [14] 0.000 s TCP 47208 → 135 [SYN]
  p1-->>p0: [15] 0.000 s TCP 135 → 47208 [RST, ACK]
  p0->>p1: [16] 0.000 s TCP 47208 → 443 [SYN]
  p1-->>p0: [17] 0.000 s TCP 443 → 47208 [RST, ACK]
  p0->>p1: [18] 0.000 s TCP 47208 → 199 [SYN]
  p1-->>p0: [19] 0.000 s TCP 199 → 47208 [RST, ACK]
  p0->>p1: [20] 0.000 s TCP 47208 → 53 [SYN]
  p1-->>p0: [21] 0.000 s TCP 53 → 47208 [RST, ACK]
  p0->>p1: [22] 0.000 s TCP 47208 → 25 [SYN]
  p1-->>p0: [23] 0.000 s TCP 25 → 47208 [RST, ACK]
  p0->>p1: [24] 0.000 s TCP 47208 → 111 [SYN]
  p1-->>p0: [25] 0.000 s TCP 111 → 47208 [RST, ACK]
  p0->>p1: [26] 0.000 s TCP 47208 → 23 [SYN]
  p1-->>p0: [27] 0.000 s TCP 23 → 47208 [RST, ACK]
  p0->>p1: [28] 0.000 s TCP 47208 → 554 [SYN]
  p1-->>p0: [29] 0.000 s TCP 554 → 47208 [RST, ACK]
  p0->>p1: [30] 0.000 s TCP 47208 → 143 [SYN]
  Note over p0,p1: 2019 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007"]
  y-axis "frames"
  bar [226, 227, 270, 272, 274, 272, 290, 218]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2049
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2049 bytes:114746
  ip                                     frames:2049 bytes:114746
    tcp                                  frames:2049 bytes:114746
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1024 55 kB        1025 59 kB        2049 114 kB        0.000000000         0.0078
```

Packets (first 40 of 2049) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 139 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000014   172.22.0.1 → 172.22.0.2   TCP 54 139 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000022   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 995 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000025   172.22.0.1 → 172.22.0.2   TCP 54 995 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000035   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000044   172.22.0.1 → 172.22.0.2   TCP 58 80 → 47208 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    7   0.000049   172.22.0.2 → 172.22.0.1   TCP 54 47208 → 80 [RST] Seq=1 Win=0 Len=0
    8   0.000055   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    9   0.000058   172.22.0.1 → 172.22.0.2   TCP 54 21 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   10   0.000063   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   11   0.000065   172.22.0.1 → 172.22.0.2   TCP 54 587 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   12   0.000070   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   13   0.000072   172.22.0.1 → 172.22.0.2   TCP 54 22 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   14   0.000077   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   15   0.000079   172.22.0.1 → 172.22.0.2   TCP 54 135 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   16   0.000084   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   17   0.000086   172.22.0.1 → 172.22.0.2   TCP 54 443 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   18   0.000091   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   19   0.000093   172.22.0.1 → 172.22.0.2   TCP 54 199 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   20   0.000098   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   21   0.000100   172.22.0.1 → 172.22.0.2   TCP 54 53 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   22   0.000124   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   23   0.000127   172.22.0.1 → 172.22.0.2   TCP 54 25 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   24   0.000132   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   25   0.000134   172.22.0.1 → 172.22.0.2   TCP 54 111 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   26   0.000139   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   27   0.000141   172.22.0.1 → 172.22.0.2   TCP 54 23 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   28   0.000147   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 554 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   29   0.000150   172.22.0.1 → 172.22.0.2   TCP 54 554 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   30   0.000155   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   31   0.000157   172.22.0.1 → 172.22.0.2   TCP 54 143 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   32   0.000162   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   33   0.000165   172.22.0.1 → 172.22.0.2   TCP 54 993 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000169   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   35   0.000171   172.22.0.1 → 172.22.0.2   TCP 54 445 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000176   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 256 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000178   172.22.0.1 → 172.22.0.2   TCP 54 256 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000183   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000185   172.22.0.1 → 172.22.0.2   TCP 54 110 → 47208 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000190   172.22.0.2 → 172.22.0.1   TCP 58 47208 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 2009 more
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
  participant A as nmap -sS
  participant V as nginx
  loop 1024 ports
    A->>V: raw SYN (win 1024, MSS only)
    V-->>A: RST/ACK (closed) or SYN/ACK (80 open)
  end
```
nmap -sS -p 1-1024; rules 1094040 and 1094041 fire.

### References

- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scan stage of Infiltration
- [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301 TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312 Active OS Fingerprinting](https://capec.mitre.org/data/definitions/312.html)
- [nmap source](https://github.com/nmap/nmap) — nmap.h (TCP_SYN_PROBE_OPTIONS = MSS 1460), tcpip.cc (th_win = htons(1024)); [nmap OS detection](https://nmap.org/book/osdetect-methods.html) (T-series probes)
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.txt) — a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "min": 500, "claim": "nmap raw SYN probes, window 1024"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "min": 500, "claim": "many distinct destination ports"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "min": 500, "claim": "RST/ACK from closed ports"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "window": 5, "min": 10, "claim": "rule 1094040: >=10 nmap SYN probes in 5 s"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2049 frames (1..20000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 1024 frame(s), expected 500..∞ [claim: nmap raw SYN probes, window 1024]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1024 frame(s) with 1024 distinct tcp.dstport value(s), expected 500..∞ [claim: many distinct destination ports]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 1023 frame(s), expected 500..∞ [claim: RST/ACK from closed ports]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 1024 frame(s), at most 1024 in any 5 s window, expected 10..∞ in 5 s [claim: rule 1094040: >=10 nmap SYN probes in 5 s]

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

- **Generator:** lab — the rules key on nmap's exact probe flags, window and options and on real RST timing, which a crafted trace cannot prove against the real nmap
- **Server/client:** victim nginx:1.27-alpine; generator built from alpine:3.20 with the distro nmap (version recorded in the trace provenance)
- **Stand-ins:** none (the rules key on packet flags and options, not addresses; a horizontal sweep across many clients is detected by the same by_src rules, which the lab exercises against one captured target)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| `cyberlab-internal-scan-generator:latest` | `sha256:94e7c6ba9454` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `d11907f276e4cd02…` | same |
| [`scan.sh`](../scan.sh) | `68e371976732b3b7…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `54faf11c25330a5a…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
Starting Nmap 7.95 ( https://nmap.org ) at 2026-12-03 10:24 UTC
Nmap scan report for victim (172.22.0.1)
Host is up (0.0000040s latency).
Not shown: 1023 closed tcp ports (reset)
PORT   STATE SERVICE
80/tcp open  http
MAC Address: 92:55:1C:64:0B:12 (Unknown)

Nmap done: 1 IP address (1 host up) scanned in 0.12 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`internal-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
