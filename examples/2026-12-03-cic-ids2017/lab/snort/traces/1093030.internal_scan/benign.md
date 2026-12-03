# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:00:42Z; regenerate with: cyberlab doc <lab> benign.pcap -->

Five browser-like page loads with 6 parallel connections each, three retries to a closed port, 40 API calls in 10 s; at most 100 SYN in any 5 s.

| | |
|---|---|
| Mission | Produce internal port-scan traces from a compromised LAN host (nmap SYN scan, OS detection, version scan with default scripts; Metasploit TCP portscan) and a benign trace of normal client traffic to the same host |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `1093030.internal_scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T09:21:21Z |
| Frames | 919 (ether, pcap) |
| Duration | 27.870428 seconds (first packet 2026-12-03 09:20:37.263307 UTC) |
| Size | 103736 bytes |
| SHA-256 | `635c22bd92fc35a65a9a823bb82f432c7793efbe48776d2c813496404d940a70` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "476 frames" --> n1
  n1 -- "443 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `ba:1d:63:ed:56:92` | `generator` (built from `generator-image/`) | 476 | 443 | Docker, while the lab ran |
| Server | `172.22.0.1` | `62:4e:a1:20:6a:11` | `victim` (built from `victim-image/`) | 443 | 476 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 919 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 49678 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.002 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.002 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [13] 0.008 s TCP 49684 → 80 [SYN]
  p0->>p1: [16] 0.008 s TCP 49698 → 80 [SYN]
  p0->>p1: [19] 0.008 s TCP 49702 → 80 [SYN]
  p0->>p1: [22] 0.008 s HTTP GET /index.html HTTP/1.1
  p0->>p1: [24] 0.009 s HTTP GET /a1.css HTTP/1.1
  p1-->>p0: [26] 0.009 s TCP HTTP/1.0 200 OK
  p0->>p1: [28] 0.009 s HTTP GET /a2.css HTTP/1.1
  p1-->>p0: [29] 0.009 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 0.010 s HTTP HTTP/1.0 200 OK  (text/html)
  p1-->>p0: [34] 0.010 s HTTP HTTP/1.0 200 OK  (text/css)
  p1-->>p0: [38] 0.010 s TCP HTTP/1.0 200 OK
  p0->>p1: [40] 0.010 s TCP 49708 → 80 [SYN]
  p0->>p1: [45] 0.010 s TCP 49714 → 80 [SYN]
  p1-->>p0: [48] 0.010 s HTTP HTTP/1.0 200 OK  (text/css)
  p0->>p1: [51] 0.011 s HTTP GET /a3.css HTTP/1.1
  p1-->>p0: [55] 0.011 s TCP HTTP/1.0 200 OK
  p1-->>p0: [57] 0.011 s HTTP HTTP/1.0 200 OK  (text/css)
  p0->>p1: [62] 0.011 s TCP 49728 → 80 [SYN]
  p0->>p1: [65] 0.011 s HTTP GET /a4.css HTTP/1.1
  p0->>p1: [67] 0.011 s TCP 49742 → 80 [SYN]
  p0->>p1: [72] 0.012 s HTTP GET /a6.css HTTP/1.1
  p0->>p1: [74] 0.012 s HTTP GET /a5.css HTTP/1.1
  p1-->>p0: [76] 0.013 s TCP HTTP/1.0 200 OK
  p1-->>p0: [78] 0.013 s TCP HTTP/1.0 200 OK
  p1-->>p0: [80] 0.013 s HTTP HTTP/1.0 200 OK  (text/css)
  p1-->>p0: [82] 0.013 s TCP HTTP/1.0 200 OK
  Note over p0,p1: 889 more frame(s) not drawn, 609 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27"]
  y-axis "frames"
  bar [96, 0, 0, 84, 0, 0, 84, 0, 0, 85, 0, 0, 84, 0, 0, 2, 2, 2, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 767
  "HTTP" : 152
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:919 bytes:89008
  ip                                     frames:919 bytes:89008
    tcp                                  frames:919 bytes:89008
      http                               frames:152 bytes:23106
        data-text-lines                  frames:76 bytes:8522
          tcp.segments                   frames:76 bytes:8522
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1               443 47 kB         476 41 kB         919 89 kB         0.000000000        27.8704
```

Packets (first 40 of 919) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 49678 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806682661 TSecr=0 WS=128
    2   0.000024   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49678 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4123019300 TSecr=2806682661 WS=128
    3   0.000047   172.22.0.2 → 172.22.0.1   TCP 66 49678 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806682661 TSecr=4123019300
    4   0.000122   172.22.0.2 → 172.22.0.1   HTTP 179 GET / HTTP/1.1 
    5   0.000132   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49678 [ACK] Seq=1 Ack=114 Win=65152 Len=0 TSval=4123019301 TSecr=2806682662
    6   0.001828   172.22.0.1 → 172.22.0.2   TCP 252 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.001860   172.22.0.2 → 172.22.0.1   TCP 66 49678 → 80 [ACK] Seq=114 Ack=187 Win=64128 Len=0 TSval=2806682663 TSecr=4123019302
    8   0.001916   172.22.0.1 → 172.22.0.2   HTTP 137 HTTP/1.0 200 OK  (text/html)
    9   0.001928   172.22.0.2 → 172.22.0.1   TCP 66 49678 → 80 [ACK] Seq=114 Ack=258 Win=64128 Len=0 TSval=2806682663 TSecr=4123019302
   10   0.001987   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49678 [FIN, ACK] Seq=258 Ack=114 Win=65152 Len=0 TSval=4123019302 TSecr=2806682663
   11   0.002448   172.22.0.2 → 172.22.0.1   TCP 66 49678 → 80 [FIN, ACK] Seq=114 Ack=259 Win=64128 Len=0 TSval=2806682664 TSecr=4123019302
   12   0.002470   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49678 [ACK] Seq=259 Ack=115 Win=65152 Len=0 TSval=4123019303 TSecr=2806682664
   13   0.007809   172.22.0.2 → 172.22.0.1   TCP 74 49684 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806682669 TSecr=0 WS=128
   14   0.007837   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49684 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4123019308 TSecr=2806682669 WS=128
   15   0.007861   172.22.0.2 → 172.22.0.1   TCP 66 49684 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806682669 TSecr=4123019308
   16   0.008026   172.22.0.2 → 172.22.0.1   TCP 74 49698 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806682669 TSecr=0 WS=128
   17   0.008046   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49698 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4123019308 TSecr=2806682669 WS=128
   18   0.008065   172.22.0.2 → 172.22.0.1   TCP 66 49698 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806682669 TSecr=4123019308
   19   0.008204   172.22.0.2 → 172.22.0.1   TCP 74 49702 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806682670 TSecr=0 WS=128
   20   0.008220   172.22.0.1 → 172.22.0.2   TCP 74 80 → 49702 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4123019309 TSecr=2806682670 WS=128
   21   0.008240   172.22.0.2 → 172.22.0.1   TCP 66 49702 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2806682670 TSecr=4123019309
   22   0.008248   172.22.0.2 → 172.22.0.1   HTTP 189 GET /index.html HTTP/1.1 
   23   0.008269   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49684 [ACK] Seq=1 Ack=124 Win=65152 Len=0 TSval=4123019309 TSecr=2806682670
   24   0.008741   172.22.0.2 → 172.22.0.1   HTTP 185 GET /a1.css HTTP/1.1 
   25   0.008758   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49698 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4123019309 TSecr=2806682670
   26   0.009367   172.22.0.1 → 172.22.0.2   TCP 252 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   27   0.009388   172.22.0.2 → 172.22.0.1   TCP 66 49684 → 80 [ACK] Seq=124 Ack=187 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   28   0.009481   172.22.0.2 → 172.22.0.1   HTTP 185 GET /a2.css HTTP/1.1 
   29   0.009491   172.22.0.1 → 172.22.0.2   TCP 250 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   30   0.009497   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49702 [ACK] Seq=1 Ack=120 Win=65152 Len=0 TSval=4123019310 TSecr=2806682671
   31   0.009509   172.22.0.2 → 172.22.0.1   TCP 66 49698 → 80 [ACK] Seq=120 Ack=185 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   32   0.009511   172.22.0.1 → 172.22.0.2   HTTP 137 HTTP/1.0 200 OK  (text/html)
   33   0.009535   172.22.0.2 → 172.22.0.1   TCP 66 49684 → 80 [ACK] Seq=124 Ack=258 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   34   0.009660   172.22.0.1 → 172.22.0.2   HTTP 74 HTTP/1.0 200 OK  (text/css)
   35   0.009669   172.22.0.2 → 172.22.0.1   TCP 66 49698 → 80 [ACK] Seq=120 Ack=193 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   36   0.009763   172.22.0.1 → 172.22.0.2   TCP 66 80 → 49698 [FIN, ACK] Seq=193 Ack=120 Win=65152 Len=0 TSval=4123019310 TSecr=2806682671
   37   0.009806   172.22.0.2 → 172.22.0.1   TCP 66 49684 → 80 [FIN, ACK] Seq=124 Ack=258 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   38   0.009833   172.22.0.1 → 172.22.0.2   TCP 250 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   39   0.009850   172.22.0.2 → 172.22.0.1   TCP 66 49702 → 80 [ACK] Seq=120 Ack=185 Win=64128 Len=0 TSval=2806682671 TSecr=4123019310
   40   0.009899   172.22.0.2 → 172.22.0.1   TCP 74 49708 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2806682671 TSecr=0 WS=128
… 879 more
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
  participant C as User
  participant V as LAN host
  C->>V: 5 page loads, 6 parallel connections each
  C->>V: 3 connects to closed 8443
  C->>V: 40 API calls on 8080 in 10 s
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
  {"filter": "http.request", "min": 70},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "window": 5, "max": 100, "claim": "under the 100-SYN-in-5 s threshold"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "min": 3, "claim": "closed-port retries (near miss)"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "window": 3, "max": 30, "claim": "under the reset-storm threshold"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "max": 0, "claim": "no nmap probe"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 919 frames (1..30000)
- PASS 'http.request' matches 76 frame(s), expected 70..∞
- PASS 'http' matches 152 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 79 frame(s), at most 20 in any 5 s window, expected 0..100 in 5 s [claim: under the 100-SYN-in-5 s threshold]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 3 frame(s), expected 3..∞ [claim: closed-port retries (near miss)]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 3 frame(s), at most 3 in any 3 s window, expected 0..30 in 3 s [claim: under the reset-storm threshold]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 0 frame(s), expected 0..0 [claim: no nmap probe]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 8 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - rates, windows and probe flags come from the real tools
- **Server/client:** victim built from python:3.12-slim sha256:5e2bdb1b0d54 (http.server on 80 and 8080); generator built from metasploitframework/metasploit-framework sha256:c8fdedcdbfa6 + Alpine nmap, nmap-scripts
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-victim:latest` | `sha256:e3d7fc302003` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1093030-internal-scan-generator:latest` | `sha256:f3ac40327afa` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 4 lines of [`benign.generator.log`](benign.generator.log)):

```text
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1093030.internal_scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
