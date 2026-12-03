# attack-os.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:16Z; regenerate with: cyberlab doc <lab> attack-os.pcap -->

Nmap -O: the T3 OS probe (SYN+FIN+PSH+URG) and other crafted probes; rule 1094042 (nmap OS fingerprint probe) fires.

| | |
|---|---|
| Mission | Traces of nmap scans from one host against a lab web server (raw SYN port scan, full-connect port scan, OS fingerprint) and of normal HTTP use, for Suricata rules 1094040-1094042 (Infiltration internal scan stage) |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312](https://capec.mitre.org/data/definitions/312.html) |
| Lab | `internal-scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:24:45Z |
| Frames | 51 (ether, pcap) |
| Duration | 1.116881 second (first packet 2026-12-03 10:24:39.132992 UTC) |
| Size | 4914 bytes |
| SHA-256 | `2a616fff3058bb8700afdb0f495400a7a82c10817f71ab890506a4d1ad3e2e97` |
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
  n0 -- "33 frames" --> n1
  n1 -- "18 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `e6:4a:16:80:e0:7f` | `generator` (built from `generator-image/`) | 33 | 18 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `1e:31:d3:f1:05:84` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 18 | 33 | Docker, while the lab ran |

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

30 of 51 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 61979 → 80 [SYN]
  p0->>p1: [3] 0.000 s TCP 61979 → 80 [RST]
  p0->>p1: [4] 0.000 s TCP 61979 → 443 [SYN]
  p1-->>p0: [5] 0.000 s TCP 443 → 61979 [RST, ACK]
  p0->>p1: [6] 0.000 s TCP 61979 → 22 [SYN]
  p1-->>p0: [7] 0.000 s TCP 22 → 61979 [RST, ACK]
  p0->>p1: [8] 0.000 s TCP 61979 → 3389 [SYN]
  p1-->>p0: [9] 0.000 s TCP 3389 → 61979 [RST, ACK]
  p0->>p1: [10] 0.112 s TCP 36945 → 80 [SYN]
  p0->>p1: [12] 0.112 s TCP 36945 → 80 [RST]
  p0->>p1: [13] 0.212 s TCP 36946 → 80 [SYN]
  p0->>p1: [15] 0.212 s TCP 36946 → 80 [RST]
  p0->>p1: [16] 0.312 s TCP 36947 → 80 [SYN]
  p0->>p1: [18] 0.312 s TCP 36947 → 80 [RST]
  p0->>p1: [19] 0.412 s TCP 36948 → 80 [SYN]
  p0->>p1: [21] 0.412 s TCP 36948 → 80 [RST]
  p0->>p1: [22] 0.512 s TCP 36949 → 80 [SYN]
  p0->>p1: [24] 0.512 s TCP 36949 → 80 [RST]
  p0->>p1: [25] 0.612 s TCP 36950 → 80 [SYN]
  p0->>p1: [27] 0.612 s TCP 36950 → 80 [RST]
  p0->>p1: [28] 0.637 s ICMP Echo (ping) request  id=0xaa21, seq=295/9985, ttl=51
  p1-->>p0: [29] 0.637 s ICMP Echo (ping) reply    id=0xaa21, seq=295/9985, ttl=6…
  p0->>p1: [30] 0.663 s ICMP Echo (ping) request  id=0xaa22, seq=296/10241, ttl=…
  p1-->>p0: [31] 0.663 s ICMP Echo (ping) reply    id=0xaa22, seq=296/10241, ttl=…
  p1-->>p0: [32] 0.688 s ICMP Destination unreachable (Port unreachable)
  p0->>p1: [33] 0.713 s TCP 36957 → 80 [SYN, ECE, CWR, Reserved]
  p0->>p1: [35] 0.713 s TCP 36957 → 80 [RST]
  p0->>p1: [37] 0.763 s TCP 36960 → 80 [FIN, SYN, PSH, URG] Urg=0
  p1-->>p0: [39] 0.788 s TCP 80 → 36961 [RST]
  p0->>p1: [40] 0.813 s TCP 36962 → 22 [SYN]
  Note over p0,p1: 21 more frame(s) not drawn, 15 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1"]
  y-axis "frames"
  bar [9, 0, 3, 0, 3, 0, 3, 0, 3, 0, 3, 0, 5, 3, 4, 3, 4, 3, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 46
  "ICMP" : 5
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:51 bytes:4074
  ip                                     frames:51 bytes:4074
    tcp                                  frames:46 bytes:2996
    icmp                                 frames:5 bytes:1078
      data                               frames:1 bytes:370
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                18 1666 bytes      33 2408 bytes      51 4074 bytes     0.000000000         1.1169
```

Packets (first 40 of 51) (`tshark -n -r attack-os.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 58 61979 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000018   172.22.0.1 → 172.22.0.2   TCP 58 80 → 61979 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
    3   0.000027   172.22.0.2 → 172.22.0.1   TCP 54 61979 → 80 [RST] Seq=1 Win=0 Len=0
    4   0.000037   172.22.0.2 → 172.22.0.1   TCP 58 61979 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    5   0.000041   172.22.0.1 → 172.22.0.2   TCP 54 443 → 61979 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    6   0.000048   172.22.0.2 → 172.22.0.1   TCP 58 61979 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    7   0.000051   172.22.0.1 → 172.22.0.2   TCP 54 22 → 61979 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    8   0.000058   172.22.0.2 → 172.22.0.1   TCP 58 61979 → 3389 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    9   0.000060   172.22.0.1 → 172.22.0.2   TCP 54 3389 → 61979 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   10   0.111848   172.22.0.2 → 172.22.0.1   TCP 74 36945 → 80 [SYN] Seq=0 Win=1 Len=0 WS=1024 MSS=1460 TSval=4294967295 TSecr=0 SACK_PERM
   11   0.111907   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36945 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126861282 TSecr=4294967295 WS=128
   12   0.111938   172.22.0.2 → 172.22.0.1   TCP 54 36945 → 80 [RST] Seq=1 Win=0 Len=0
   13   0.212036   172.22.0.2 → 172.22.0.1   TCP 74 36946 → 80 [SYN] Seq=0 Win=63 Len=0 MSS=1400 WS=1 SACK_PERM TSval=4294967295 TSecr=0
   14   0.212098   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36946 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126861382 TSecr=4294967295 WS=128
   15   0.212129   172.22.0.2 → 172.22.0.1   TCP 54 36946 → 80 [RST] Seq=1 Win=0 Len=0
   16   0.312067   172.22.0.2 → 172.22.0.1   TCP 74 36947 → 80 [SYN] Seq=0 Win=4 Len=0 TSval=4294967295 TSecr=0 WS=32 MSS=640
   17   0.312088   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36947 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 TSval=4126861482 TSecr=4294967295 WS=128
   18   0.312098   172.22.0.2 → 172.22.0.1   TCP 54 36947 → 80 [RST] Seq=1 Win=0 Len=0
   19   0.412164   172.22.0.2 → 172.22.0.1   TCP 70 36948 → 80 [SYN] Seq=0 Win=4 Len=0 SACK_PERM TSval=4294967295 TSecr=0 WS=1024
   20   0.412197   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36948 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126861582 TSecr=4294967295 WS=128
   21   0.412210   172.22.0.2 → 172.22.0.1   TCP 54 36948 → 80 [RST] Seq=1 Win=0 Len=0
   22   0.512207   172.22.0.2 → 172.22.0.1   TCP 74 36949 → 80 [SYN] Seq=0 Win=16 Len=0 MSS=536 SACK_PERM TSval=4294967295 TSecr=0 WS=1024
   23   0.512220   172.22.0.1 → 172.22.0.2   TCP 74 80 → 36949 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126861682 TSecr=4294967295 WS=128
   24   0.512228   172.22.0.2 → 172.22.0.1   TCP 54 36949 → 80 [RST] Seq=1 Win=0 Len=0
   25   0.612400   172.22.0.2 → 172.22.0.1   TCP 70 36950 → 80 [SYN] Seq=0 Win=512 Len=0 MSS=265 SACK_PERM TSval=4294967295 TSecr=0
   26   0.612438   172.22.0.1 → 172.22.0.2   TCP 70 80 → 36950 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126861783 TSecr=4294967295
   27   0.612453   172.22.0.2 → 172.22.0.1   TCP 54 36950 → 80 [RST] Seq=1 Win=0 Len=0
   28   0.637449   172.22.0.2 → 172.22.0.1   ICMP 162 Echo (ping) request  id=0xaa21, seq=295/9985, ttl=51
   29   0.637459   172.22.0.1 → 172.22.0.2   ICMP 162 Echo (ping) reply    id=0xaa21, seq=295/9985, ttl=64 (request in 28)
   30   0.662518   172.22.0.2 → 172.22.0.1   ICMP 192 Echo (ping) request  id=0xaa22, seq=296/10241, ttl=38
   31   0.662526   172.22.0.1 → 172.22.0.2   ICMP 192 Echo (ping) reply    id=0xaa22, seq=296/10241, ttl=64 (request in 30)
   32   0.687616   172.22.0.1 → 172.22.0.2   ICMP 370 Destination unreachable (Port unreachable)
   33   0.712644   172.22.0.2 → 172.22.0.1   TCP 66 36957 → 80 [SYN, ECE, CWR, Reserved] Seq=0 Win=3 Len=0 WS=1024 MSS=1460 SACK_PERM
   34   0.712661   172.22.0.1 → 172.22.0.2   TCP 66 80 → 36957 [SYN, ACK, ECE] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460 SACK_PERM WS=128
   35   0.712674   172.22.0.2 → 172.22.0.1   TCP 54 36957 → 80 [RST] Seq=1 Win=0 Len=0
   36   0.737692   172.22.0.2 → 172.22.0.1   TCP 74 36959 → 80 [<None>] Seq=1 Win=128 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   37   0.762764   172.22.0.2 → 172.22.0.1   TCP 74 36960 → 80 [FIN, SYN, PSH, URG] Seq=0 Win=256 Urg=0 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   38   0.787913   172.22.0.2 → 172.22.0.1   TCP 74 36961 → 80 [ACK] Seq=1 Ack=1 Win=1024 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
   39   0.787943   172.22.0.1 → 172.22.0.2   TCP 54 80 → 36961 [RST] Seq=1 Win=0 Len=0
   40   0.812970   172.22.0.2 → 172.22.0.1   TCP 74 36962 → 22 [SYN] Seq=0 Win=31337 Len=0 WS=1024 MSS=265 TSval=4294967295 TSecr=0 SACK_PERM
… 11 more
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
  participant A as nmap -O
  participant V as nginx
  A->>V: T3 probe SYN+FIN+PSH+URG, and other crafted probes
  V-->>A: replies nmap reads for fingerprinting
```
nmap -O OS-detection probes; rule 1094042 fires on the T3 probe.

### References

- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scan stage of Infiltration
- [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301 TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312 Active OS Fingerprinting](https://capec.mitre.org/data/definitions/312.html)
- [nmap source](https://github.com/nmap/nmap) — nmap.h (TCP_SYN_PROBE_OPTIONS = MSS 1460), tcpip.cc (th_win = htons(1024)); [nmap OS detection](https://nmap.org/book/osdetect-methods.html) (T-series probes)
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.txt) — a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.fin == 1 && tcp.flags.push == 1 && tcp.flags.urg == 1", "min": 1, "claim": "the nmap T3 OS probe (SYN+FIN+PSH+URG)"},
  {"filter": "tcp", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 51 frames (1..20000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.fin == 1 && tcp.flags.push == 1 && tcp.flags.urg == 1' matches 4 frame(s), expected 1..∞ [claim: the nmap T3 OS probe (SYN+FIN+PSH+URG)]
- PASS 'tcp' matches 46 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-os"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-os.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-os.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on nmap's exact probe flags, window and options and on real RST timing, which a crafted trace cannot prove against the real nmap
- **Server/client:** victim nginx:1.27-alpine; generator built from alpine:3.20 with the distro nmap (version recorded in the trace provenance)
- **Stand-ins:** none (the rules key on packet flags and options, not addresses; a horizontal sweep across many clients is detected by the same by_src rules, which the lab exercises against one captured target)
- **Command:** `cyberlab run <lab> attack-os`
- **Environment:** `MODE=attack-os`, `PCAP=attack-os`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-os.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| `cyberlab-internal-scan-generator:latest` | `sha256:c3a566135ed6` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `d11907f276e4cd02…` | same |
| [`scan.sh`](../scan.sh) | `68e371976732b3b7…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `54faf11c25330a5a…` | same |

Generator output (last 15 lines of [`attack-os.generator.log`](attack-os.generator.log)):

```text

PORT     STATE  SERVICE
22/tcp   closed ssh
80/tcp   open   http
443/tcp  closed https
3389/tcp closed ms-wbt-server
MAC Address: 1E:31:D3:F1:05:84 (Unknown)
Device type: general purpose|router
Running: Linux 4.X|5.X, MikroTik RouterOS 7.X
OS CPE: cpe:/o:linux:linux_kernel:4 cpe:/o:linux:linux_kernel:5 cpe:/o:mikrotik:routeros:7 cpe:/o:linux:linux_kernel:5.6.3
OS details: Linux 4.15 - 5.19, OpenWrt 21.02 (Linux 5.4), MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3)
Network Distance: 1 hop

OS detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 1.43 seconds
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`internal-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-os` with the copy as `<lab-dir>`. It regenerates `out/attack-os.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
