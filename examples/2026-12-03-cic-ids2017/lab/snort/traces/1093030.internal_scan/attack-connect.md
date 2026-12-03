# attack-connect.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:42Z; regenerate with: cyberlab doc <lab> attack-connect.pcap -->

Metasploit auxiliary/scanner/portscan/tcp over 1-1024 with 10 threads: kernel SYNs, full connects to open ports.

| | |
|---|---|
| Mission | Produce internal port-scan traces from a compromised LAN host (nmap SYN scan, OS detection, version scan with default scripts; Metasploit TCP portscan) and a benign trace of normal client traffic to the same host |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `1093030.internal_scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:20:25Z |
| Frames | 2052 (ether, pcap) |
| Duration | 2.049590 seconds (first packet 2026-12-03 09:20:07.405833 UTC) |
| Size | 164212 bytes |
| SHA-256 | `206e38d30062c42252100aeeb62a7aef9b9329e49f5a0bca396ea2624dbc5542` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "1027 frames" --> n1
  n1 -- "1025 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `a2:c9:9c:2a:83:b1` | `generator` (built from `generator-image/`) | 1027 | 1025 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `de:f6:58:d8:de:ed` | `victim` (built from `victim-image/`) | 1025 | 1027 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (attack.mitre.org/techniques/T1046/, fetched 2026-12-03) |
| ATT&CK technique | [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery (fetched 2026-12-03) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (mapped from T1046 by fetch_intel.py --capec, fetched 2026-12-03) |
| Other | — | no CVE (scanning exploits no vulnerability) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap sources fetched 2026-12-03 (scan_engine_raw.cc/tcpip.cc raw SYN window 1024; osscan2.cc probe flags/windows: T3 SYN+FIN+URG+PSH window 256, ECN probe SYN+ECE+CWR window 3; nselib/http.lua NSE User-Agent) and the nmap reference guide -> the real nmap 7.9x from Alpine and the real Metasploit 6.5.13 portscan module, T4 timing, ports 1-1024

## What it contains

- **Protocol:** TCP (and HTTP for NSE)
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1093030-1093035
- **Mission scope:** TCP port scanning between hosts of one LAN, for Snort 3 rules sids 1093030-1093035 (issue #90, CIC-IDS2017 "Infiltration": after compromise the Vista host runs a portscan and nmap scans against all internal clients)
- **Requested:** 2026-12-03: snort-rule-generator issue #90 Infiltration (internal scan stage) -> attack.pcap, attack-connect.pcap, benign.pcap

### Exchange

30 of 2052 frames, in order (pure TCP ACKs left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 41207 → 2 [SYN]
  p1-->>p0: [2] 0.000 s TCP 2 → 41207 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 35371 → 3 [SYN]
  p1-->>p0: [4] 0.000 s TCP 3 → 35371 [RST, ACK]
  p0->>p1: [5] 0.001 s TCP 45595 → 4 [SYN]
  p1-->>p0: [6] 0.001 s TCP 4 → 45595 [RST, ACK]
  p0->>p1: [7] 0.002 s TCP 38545 → 5 [SYN]
  p1-->>p0: [8] 0.002 s TCP 5 → 38545 [RST, ACK]
  p0->>p1: [9] 0.003 s TCP 40573 → 6 [SYN]
  p1-->>p0: [10] 0.003 s TCP 6 → 40573 [RST, ACK]
  p0->>p1: [11] 0.003 s TCP 44087 → 7 [SYN]
  p1-->>p0: [12] 0.003 s TCP 7 → 44087 [RST, ACK]
  p0->>p1: [13] 0.004 s TCP 39783 → 8 [SYN]
  p1-->>p0: [14] 0.004 s TCP 8 → 39783 [RST, ACK]
  p0->>p1: [15] 0.004 s TCP 34023 → 9 [SYN]
  p1-->>p0: [16] 0.004 s TCP 9 → 34023 [RST, ACK]
  p0->>p1: [17] 0.004 s TCP 35467 → 10 [SYN]
  p1-->>p0: [18] 0.004 s TCP 10 → 35467 [RST, ACK]
  p0->>p1: [19] 0.005 s TCP 41951 → 1 [SYN]
  p1-->>p0: [20] 0.005 s TCP 1 → 41951 [RST, ACK]
  p0->>p1: [21] 0.018 s TCP 46003 → 11 [SYN]
  p1-->>p0: [22] 0.018 s TCP 11 → 46003 [RST, ACK]
  p0->>p1: [23] 0.018 s TCP 44755 → 12 [SYN]
  p1-->>p0: [24] 0.018 s TCP 12 → 44755 [RST, ACK]
  p0->>p1: [25] 0.019 s TCP 45823 → 13 [SYN]
  p1-->>p0: [26] 0.019 s TCP 13 → 45823 [RST, ACK]
  p0->>p1: [27] 0.022 s TCP 43181 → 14 [SYN]
  p1-->>p0: [28] 0.022 s TCP 14 → 43181 [RST, ACK]
  p0->>p1: [29] 0.022 s TCP 34219 → 15 [SYN]
  p1-->>p0: [30] 0.022 s TCP 15 → 34219 [RST, ACK]
  Note over p0,p1: 2022 more frame(s) not drawn, 2 of them pure TCP ACKs
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [132, 52, 54, 18, 140, 48, 92, 88, 60, 140, 120, 120, 60, 204, 56, 140, 120, 84, 196, 40, 88]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2052
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2052 bytes:131356
  ip                                     frames:2052 bytes:131356
    tcp                                  frames:2052 bytes:131356
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1025 55 kB        1027 75 kB        2052 131 kB        0.000000000         2.0496
```

Packets (first 40 of 2052) (`tshark -n -r attack-connect.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 41207 → 2 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652804 TSecr=0 WS=128
    2   0.000021   172.22.0.1 → 172.22.0.2   TCP 54 2 → 41207 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000345   172.22.0.2 → 172.22.0.1   TCP 74 35371 → 3 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652804 TSecr=0 WS=128
    4   0.000357   172.22.0.1 → 172.22.0.2   TCP 54 3 → 35371 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.001324   172.22.0.2 → 172.22.0.1   TCP 74 45595 → 4 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652805 TSecr=0 WS=128
    6   0.001339   172.22.0.1 → 172.22.0.2   TCP 54 4 → 45595 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.001733   172.22.0.2 → 172.22.0.1   TCP 74 38545 → 5 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652806 TSecr=0 WS=128
    8   0.001744   172.22.0.1 → 172.22.0.2   TCP 54 5 → 38545 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.002936   172.22.0.2 → 172.22.0.1   TCP 74 40573 → 6 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652807 TSecr=0 WS=128
   10   0.002948   172.22.0.1 → 172.22.0.2   TCP 54 6 → 40573 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.003319   172.22.0.2 → 172.22.0.1   TCP 74 44087 → 7 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652807 TSecr=0 WS=128
   12   0.003331   172.22.0.1 → 172.22.0.2   TCP 54 7 → 44087 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.003679   172.22.0.2 → 172.22.0.1   TCP 74 39783 → 8 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652808 TSecr=0 WS=128
   14   0.003688   172.22.0.1 → 172.22.0.2   TCP 54 8 → 39783 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.004077   172.22.0.2 → 172.22.0.1   TCP 74 34023 → 9 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652808 TSecr=0 WS=128
   16   0.004088   172.22.0.1 → 172.22.0.2   TCP 54 9 → 34023 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.004466   172.22.0.2 → 172.22.0.1   TCP 74 35467 → 10 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652808 TSecr=0 WS=128
   18   0.004476   172.22.0.1 → 172.22.0.2   TCP 54 10 → 35467 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.004601   172.22.0.2 → 172.22.0.1   TCP 74 41951 → 1 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652809 TSecr=0 WS=128
   20   0.004611   172.22.0.1 → 172.22.0.2   TCP 54 1 → 41951 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.017519   172.22.0.2 → 172.22.0.1   TCP 74 46003 → 11 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652821 TSecr=0 WS=128
   22   0.017544   172.22.0.1 → 172.22.0.2   TCP 54 11 → 46003 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.018132   172.22.0.2 → 172.22.0.1   TCP 74 44755 → 12 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652822 TSecr=0 WS=128
   24   0.018147   172.22.0.1 → 172.22.0.2   TCP 54 12 → 44755 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   25   0.018606   172.22.0.2 → 172.22.0.1   TCP 74 45823 → 13 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652822 TSecr=0 WS=128
   26   0.018624   172.22.0.1 → 172.22.0.2   TCP 54 13 → 45823 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.021724   172.22.0.2 → 172.22.0.1   TCP 74 43181 → 14 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652826 TSecr=0 WS=128
   28   0.021738   172.22.0.1 → 172.22.0.2   TCP 54 14 → 43181 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.022063   172.22.0.2 → 172.22.0.1   TCP 74 34219 → 15 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652826 TSecr=0 WS=128
   30   0.022074   172.22.0.1 → 172.22.0.2   TCP 54 15 → 34219 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   31   0.022438   172.22.0.2 → 172.22.0.1   TCP 74 42757 → 16 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652826 TSecr=0 WS=128
   32   0.022450   172.22.0.1 → 172.22.0.2   TCP 54 16 → 42757 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   33   0.022776   172.22.0.2 → 172.22.0.1   TCP 74 41071 → 17 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652827 TSecr=0 WS=128
   34   0.022785   172.22.0.1 → 172.22.0.2   TCP 54 17 → 41071 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   35   0.024018   172.22.0.2 → 172.22.0.1   TCP 74 43251 → 18 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652828 TSecr=0 WS=128
   36   0.024030   172.22.0.1 → 172.22.0.2   TCP 54 18 → 43251 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   37   0.024337   172.22.0.2 → 172.22.0.1   TCP 74 44759 → 19 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652828 TSecr=0 WS=128
   38   0.024346   172.22.0.1 → 172.22.0.2   TCP 54 19 → 44759 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   39   0.024761   172.22.0.2 → 172.22.0.1   TCP 74 38271 → 20 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806652829 TSecr=0 WS=128
   40   0.024772   172.22.0.1 → 172.22.0.2   TCP 54 20 → 38271 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
… 2012 more
```

</details>

## Mechanism: Internal port scan from a compromised host

**Who is who:** the attacker is the lab `generator` service, playing the compromised LAN host that runs nmap and the Metasploit portscan module; the victim is the `victim` service, another LAN host with web servers on 80 and 8080 and every other port closed. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Compromised host (nmap / Metasploit)
  participant V as LAN host
  loop every port 1-1024
    A->>V: SYN
    V-->>A: RST/ACK seq 0 (closed) or SYN/ACK (open)
  end
  A->>V: OS-detection probes (T1-T7, ECN)
  A->>V: HTTP requests with the NSE User-Agent
```

After the compromise the attacker maps the internal network from the victim host. nmap's SYN scan sends raw SYNs with window 1024 and only an MSS option; closed ports answer RST/ACK with sequence 0 (RFC 9293 3.10.7.1). OS detection adds probes with flag sets and windows no TCP stack sends (T3: SYN+FIN+URG+PSH, window 256; ECN: SYN+ECE+CWR, window 3). Version detection with default scripts sends HTTP requests with the NSE User-Agent. Metasploit's TCP portscan uses full kernel connects, so only the SYN rate gives it away. A detector counts SYNs and resets per host and matches the fixed probe shapes.

### In this trace

```mermaid
sequenceDiagram
  participant A as Metasploit portscan/tcp
  participant V as LAN host
  loop 1-1024, 10 threads
    A->>V: connect() (kernel SYN)
    V-->>A: RST/ACK or SYN/ACK then FIN
  end
```

### References

- [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) - SYN and connect scans
- [nmap OS detection methods](https://nmap.org/book/osdetect-methods.html) - T1-T7 and ECN probes
- [nmap osscan2.cc](https://github.com/nmap/nmap/blob/master/osscan2.cc) - probe flags and windows
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua) - NSE User-Agent
- [RFC 9293 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) - closed port answers RST with seq 0
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/) - Network Service Discovery
- [MITRE ATT&CK T1018](https://attack.mitre.org/techniques/T1018/) - Remote System Discovery
- [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) - Port Scanning

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 1000, "claim": "one full connect attempt per port 1-1024"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "max": 0, "claim": "kernel SYNs, not nmap raw probes"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "window": 5, "min": 101, "claim": ">100 SYN in 5 s (rule 1093032 threshold)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2052 frames (1..30000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1024 frame(s), expected 1000..∞ [claim: one full connect attempt per port 1-1024]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 0 frame(s), expected 0..0 [claim: kernel SYNs, not nmap raw probes]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1024 frame(s), at most 1024 in any 5 s window, expected 101..∞ in 5 s [claim: >100 SYN in 5 s (rule 1093032 threshold)]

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

- **Generator:** lab - rates, windows and probe flags come from the real tools
- **Server/client:** victim built from python:3.12-slim sha256:5e2bdb1b0d54 (http.server on 80 and 8080); generator built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 + Alpine nmap, nmap-scripts
- **Command:** `cyberlab run <lab> attack-connect`
- **Environment:** `MODE=attack-connect`, `PCAP=attack-connect`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-connect.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-victim:latest` | `sha256:4bc017a07514` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-generator:latest` | `sha256:5f6c6a187ccc` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| base `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | `sha256:c8fdedcdbfa6` | `metasploitframework/metasploit-framework@sha256:c8fdedcdbfa61fade1ddd82648479d588f0c3315307560b05001ee7552ced3f9` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `3042fbc56b6ce3e8…` | same |
| [`gen/gen.sh`](../gen/gen.sh) | `4e653e66f632679c…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `b2feef8cf47f4714…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `b0d49d1570c8f646…` | same |

Generator output (last 7 lines of [`attack-connect.generator.log`](attack-connect.generator.log)):

```text
RHOSTS => 172.22.0.1
PORTS => 1-1024
THREADS => 10
[+] 172.22.0.1            - 172.22.0.1:80 - TCP OPEN
[*] 172.22.0.1            - Scanned 1 of 1 hosts (100% complete)
[*] Auxiliary module execution completed
done attack-connect
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093030.internal_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-connect` with the copy as `<lab-dir>`. It regenerates `out/attack-connect.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
