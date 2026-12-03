# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-03T10:34:16Z; regenerate with: cyberlab doc <lab> benign.pcap -->

5 ordinary HTTP GETs to port 80; rules 1094040-1094042 stay silent.

| | |
|---|---|
| Mission | Traces of nmap scans from one host against a lab web server (raw SYN port scan, full-connect port scan, OS fingerprint) and of normal HTTP use, for Suricata rules 1094040-1094042 (Infiltration internal scan stage) |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-287](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312](https://capec.mitre.org/data/definitions/312.html) |
| Lab | `internal-scan` |
| Origin | **lab capture** |
| Created | 2026-12-03T10:25:04Z |
| Frames | 60 (ether, pcap) |
| Duration | 4.023189 seconds (first packet 2026-12-03 10:24:54.004295 UTC) |
| Size | 9894 bytes |
| SHA-256 | `18a4dab980408303cc2dd6816c48338f367b5c879b60b499b625ebd7f14b0ed9` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "35 frames" --> n1
  n1 -- "25 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `76:ec:be:2a:20:c9` | `generator` (built from `generator-image/`) | 35 | 25 | Docker, while the lab ran |
| Server | `172.22.0.1` | `22:71:87:a9:02:aa` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 25 | 35 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

20 of 60 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 46472 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.000 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 1.004 s TCP 46474 → 80 [SYN]
  p0->>p1: [16] 1.004 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 1.004 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 1.004 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 2.012 s TCP 46490 → 80 [SYN]
  p0->>p1: [28] 2.012 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 2.012 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 2.012 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 3.017 s TCP 46498 → 80 [SYN]
  p0->>p1: [40] 3.017 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 3.018 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 3.018 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 4.023 s TCP 46510 → 80 [SYN]
  p0->>p1: [52] 4.023 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 4.023 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 4.023 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 40 more frame(s) not drawn, 40 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12, 0, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 50
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:8910
  ip                                     frames:60 bytes:8910
    tcp                                  frames:60 bytes:8910
      http                               frames:10 bytes:4340
        data-text-lines                  frames:5 bytes:3405
          tcp.segments                   frames:5 bytes:3405
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                25 5955 bytes      35 2955 bytes      60 8910 bytes     0.000000000         4.0232
```

Packets (first 40 of 60) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 46472 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810539402 TSecr=0 WS=128
    2   0.000020   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46472 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126876041 TSecr=2810539402 WS=128
    3   0.000040   172.22.0.2 → 172.22.0.1   TCP 66 46472 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810539402 TSecr=4126876041
    4   0.000080   172.22.0.2 → 172.22.0.1   HTTP 187 GET / HTTP/1.1 
    5   0.000086   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46472 [ACK] Seq=1 Ack=122 Win=65152 Len=0 TSval=4126876041 TSecr=2810539402
    6   0.000293   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000308   172.22.0.2 → 172.22.0.1   TCP 66 46472 → 80 [ACK] Seq=122 Ack=239 Win=64128 Len=0 TSval=2810539403 TSecr=4126876042
    8   0.000325   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
    9   0.000332   172.22.0.2 → 172.22.0.1   TCP 66 46472 → 80 [ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810539403 TSecr=4126876042
   10   0.000586   172.22.0.2 → 172.22.0.1   TCP 66 46472 → 80 [FIN, ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810539403 TSecr=4126876042
   11   0.000653   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46472 [FIN, ACK] Seq=854 Ack=123 Win=65152 Len=0 TSval=4126876042 TSecr=2810539403
   12   0.000672   172.22.0.2 → 172.22.0.1   TCP 66 46472 → 80 [ACK] Seq=123 Ack=855 Win=63616 Len=0 TSval=2810539403 TSecr=4126876042
   13   1.004174   172.22.0.2 → 172.22.0.1   TCP 74 46474 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810540407 TSecr=0 WS=128
   14   1.004193   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46474 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126877046 TSecr=2810540407 WS=128
   15   1.004210   172.22.0.2 → 172.22.0.1   TCP 66 46474 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810540407 TSecr=4126877046
   16   1.004246   172.22.0.2 → 172.22.0.1   HTTP 187 GET / HTTP/1.1 
   17   1.004251   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46474 [ACK] Seq=1 Ack=122 Win=65152 Len=0 TSval=4126877046 TSecr=2810540407
   18   1.004445   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   1.004463   172.22.0.2 → 172.22.0.1   TCP 66 46474 → 80 [ACK] Seq=122 Ack=239 Win=64128 Len=0 TSval=2810540407 TSecr=4126877046
   20   1.004484   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   21   1.004491   172.22.0.2 → 172.22.0.1   TCP 66 46474 → 80 [ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810540407 TSecr=4126877046
   22   1.004754   172.22.0.2 → 172.22.0.1   TCP 66 46474 → 80 [FIN, ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810540407 TSecr=4126877046
   23   1.004782   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46474 [FIN, ACK] Seq=854 Ack=123 Win=65152 Len=0 TSval=4126877046 TSecr=2810540407
   24   1.004801   172.22.0.2 → 172.22.0.1   TCP 66 46474 → 80 [ACK] Seq=123 Ack=855 Win=63616 Len=0 TSval=2810540407 TSecr=4126877046
   25   2.011819   172.22.0.2 → 172.22.0.1   TCP 74 46490 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810541414 TSecr=0 WS=128
   26   2.011857   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46490 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126878053 TSecr=2810541414 WS=128
   27   2.011891   172.22.0.2 → 172.22.0.1   TCP 66 46490 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810541414 TSecr=4126878053
   28   2.011959   172.22.0.2 → 172.22.0.1   HTTP 187 GET / HTTP/1.1 
   29   2.011969   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46490 [ACK] Seq=1 Ack=122 Win=65152 Len=0 TSval=4126878053 TSecr=2810541414
   30   2.012282   172.22.0.1 → 172.22.0.2   TCP 304 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   2.012314   172.22.0.2 → 172.22.0.1   TCP 66 46490 → 80 [ACK] Seq=122 Ack=239 Win=64128 Len=0 TSval=2810541415 TSecr=4126878054
   32   2.012352   172.22.0.1 → 172.22.0.2   HTTP 681 HTTP/1.1 200 OK  (text/html)
   33   2.012380   172.22.0.2 → 172.22.0.1   TCP 66 46490 → 80 [ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810541415 TSecr=4126878054
   34   2.012863   172.22.0.2 → 172.22.0.1   TCP 66 46490 → 80 [FIN, ACK] Seq=122 Ack=854 Win=63616 Len=0 TSval=2810541415 TSecr=4126878054
   35   2.012909   172.22.0.1 → 172.22.0.2   TCP 66 80 → 46490 [FIN, ACK] Seq=854 Ack=123 Win=65152 Len=0 TSval=4126878054 TSecr=2810541415
   36   2.012943   172.22.0.2 → 172.22.0.1   TCP 66 46490 → 80 [ACK] Seq=123 Ack=855 Win=63616 Len=0 TSval=2810541415 TSecr=4126878054
   37   3.017364   172.22.0.2 → 172.22.0.1   TCP 74 46498 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2810542420 TSecr=0 WS=128
   38   3.017389   172.22.0.1 → 172.22.0.2   TCP 74 80 → 46498 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4126879059 TSecr=2810542420 WS=128
   39   3.017411   172.22.0.2 → 172.22.0.1   TCP 66 46498 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2810542420 TSecr=4126879059
   40   3.017455   172.22.0.2 → 172.22.0.1   HTTP 187 GET / HTTP/1.1
… 20 more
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
  participant U as Client
  participant V as nginx
  loop 5
    U->>V: GET / HTTP/1.1
    V-->>U: 200 OK
  end
```
5 ordinary HTTP GETs to one port; rules 1094040-1094042 stay silent.

### References

- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scan stage of Infiltration
- [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301 TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312 Active OS Fingerprinting](https://capec.mitre.org/data/definitions/312.html)
- [nmap source](https://github.com/nmap/nmap) — nmap.h (TCP_SYN_PROBE_OPTIONS = MSS 1460), tcpip.cc (th_win = htons(1024)); [nmap OS detection](https://nmap.org/book/osdetect-methods.html) (T-series probes)
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.txt) — a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 5, "claim": "5 HTTP GETs"},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "distinct": "tcp.dstport", "max": 1, "claim": "one destination port"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1", "max": 5, "claim": "few or no closed-port resets"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.fin == 1", "max": 0, "claim": "no OS-probe packets"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..20000)
- PASS 'http.request' matches 5 frame(s), expected 5..∞ [claim: 5 HTTP GETs]
- PASS 'http' matches 10 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 5 frame(s) with 1 distinct tcp.dstport value(s), expected 0..1 [claim: one destination port]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1' matches 0 frame(s), expected 0..5 [claim: few or no closed-port resets]
- PASS 'tcp.flags.syn == 1 && tcp.flags.fin == 1' matches 0 frame(s), expected 0..0 [claim: no OS-probe packets]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on nmap's exact probe flags, window and options and on real RST timing, which a crafted trace cannot prove against the real nmap
- **Server/client:** victim nginx:1.27-alpine; generator built from alpine:3.20 with the distro nmap (version recorded in the trace provenance)
- **Stand-ins:** none (the rules key on packet flags and options, not addresses; a horizontal sweep across many clients is detected by the same by_src rules, which the lab exercises against one captured target)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/scan.sh` |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-internal-scan-generator:latest` | `sha256:12d86050e876` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `d11907f276e4cd02…` | same |
| [`scan.sh`](../scan.sh) | `68e371976732b3b7…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `54faf11c25330a5a…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign: 5 HTTP GETs done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`internal-scan`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
