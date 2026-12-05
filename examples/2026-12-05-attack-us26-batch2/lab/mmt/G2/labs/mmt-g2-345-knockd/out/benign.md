# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:01:32Z; regenerate with: cyberlab doc <lab> benign.pcap -->

HTTP to 8080 and one ssh attempt to the filtered 22 with SYN retransmissions; rule 345 stays silent.

| | |
|---|---|
| Mission | port knocking with knockd to open a hidden SSH port, plus ordinary connections and a filtered-port retry as benign |
| Standards | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) |
| Lab | `mmt-g2-345-knockd` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:31Z |
| Frames | 76 (ether, pcap) |
| Duration | 6.551378 seconds (first packet 2026-12-05 21:01:10.365246 UTC) |
| Size | 8206 bytes |
| SHA-256 | `e0cadfcc446b280ff69f9fa41584c15c76e6e8bf47c3b950acaec5140c9086a3` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.27.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "40 frames" --> n1
  n1 -- "36 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `6e:97:8a:cf:18:7b` | `generator` (built from `generator-image/`) | 40 | 36 | Docker, while the lab ran |
| Server | `172.27.0.1` | `9e:1e:06:6b:af:35` | `victim` (built from `victim-image/`) | 36 | 40 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1205.001](https://attack.mitre.org/techniques/T1205/001/) | Traffic Signaling: Port Knocking (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** jvinet/knock knockd.conf example (openSSH sequence 7000,8000,9000, seq_timeout 5) and knock.c (one non-blocking connect per port) → knock, then ssh

## What it contains

- **Protocol:** TCP (knock ports 7000, 8000, 9000; SSH 22; HTTP 8080)
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 345
- **Mission scope:** TCP SYN port knocking (knockd) to open sshd, for an mmt-security rule
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap

### Exchange

28 of 76 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s TCP 38750 → 8080 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s TCP HTTP/1.1 200 OK
  p1-->>p0: [8] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [13] 0.509 s TCP 38752 → 8080 [SYN]
  p0->>p1: [16] 0.509 s HTTP GET / HTTP/1.1
  p1-->>p0: [18] 0.509 s TCP HTTP/1.1 200 OK
  p1-->>p0: [20] 0.510 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [25] 1.015 s TCP 38758 → 8080 [SYN]
  p0->>p1: [28] 1.015 s HTTP GET / HTTP/1.1
  p1-->>p0: [30] 1.015 s TCP HTTP/1.1 200 OK
  p1-->>p0: [32] 1.015 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [37] 1.522 s TCP 57562 → 8080 [SYN]
  p0->>p1: [40] 1.523 s HTTP GET / HTTP/1.1
  p1-->>p0: [42] 1.523 s TCP HTTP/1.1 200 OK
  p1-->>p0: [44] 1.523 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [49] 2.030 s TCP 57564 → 8080 [SYN]
  p0->>p1: [52] 2.030 s HTTP GET / HTTP/1.1
  p1-->>p0: [54] 2.030 s TCP HTTP/1.1 200 OK
  p1-->>p0: [56] 2.030 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [61] 2.541 s TCP 59378 → 22 [SYN]
  p0->>p1: [62] 3.583 s TCP [TCP Retransmission] 59378 → 22 [SYN]
  p0->>p1: [63] 4.607 s TCP [TCP Retransmission] 59378 → 22 [SYN]
  p0->>p1: [64] 5.631 s TCP [TCP Retransmission] 59378 → 22 [SYN]
  p0->>p1: [65] 6.551 s TCP 57580 → 8080 [SYN]
  p0->>p1: [68] 6.551 s HTTP GET /index.html HTTP/1.1
  p1-->>p0: [70] 6.551 s TCP HTTP/1.1 200 OK
  p1-->>p0: [72] 6.551 s HTTP HTTP/1.1 200 OK  (text/html)
  Note over p0,p1: 48 more frame(s) not drawn, 48 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5"]
  y-axis "frames"
  bar [12, 12, 12, 12, 12, 1, 0, 1, 0, 1, 0, 1, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 64
  "HTTP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:76 bytes:6966
  ip                                     frames:76 bytes:6966
    tcp                                  frames:76 bytes:6966
      http                               frames:12 bytes:1360
        data-text-lines                  frames:6 bytes:504
          tcp.segments                   frames:6 bytes:504
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                36 3786 bytes      40 3180 bytes      76 6966 bytes     0.000000000         6.5514
```

Packets (first 40 of 76) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   TCP 74 38750 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200778792 TSecr=0 WS=1024
    2   0.000028   172.27.0.1 → 172.27.0.2   TCP 74 8080 → 38750 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273127804 TSecr=3200778792 WS=1024
    3   0.000045   172.27.0.2 → 172.27.0.1   TCP 66 38750 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200778792 TSecr=1273127804
    4   0.000100   172.27.0.2 → 172.27.0.1   HTTP 141 GET / HTTP/1.1 
    5   0.000110   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38750 [ACK] Seq=1 Ack=76 Win=65536 Len=0 TSval=1273127804 TSecr=3200778792
    6   0.000461   172.27.0.1 → 172.27.0.2   TCP 275 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
    7   0.000508   172.27.0.2 → 172.27.0.1   TCP 66 38750 → 8080 [ACK] Seq=76 Ack=210 Win=64512 Len=0 TSval=3200778793 TSecr=1273127805
    8   0.000596   172.27.0.1 → 172.27.0.2   HTTP 84 HTTP/1.1 200 OK  (text/html)
    9   0.000610   172.27.0.2 → 172.27.0.1   TCP 66 38750 → 8080 [ACK] Seq=76 Ack=228 Win=64512 Len=0 TSval=3200778793 TSecr=1273127805
   10   0.000622   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38750 [FIN, ACK] Seq=228 Ack=76 Win=65536 Len=0 TSval=1273127805 TSecr=3200778793
   11   0.000656   172.27.0.2 → 172.27.0.1   TCP 66 38750 → 8080 [FIN, ACK] Seq=76 Ack=229 Win=64512 Len=0 TSval=3200778793 TSecr=1273127805
   12   0.000665   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38750 [ACK] Seq=229 Ack=77 Win=65536 Len=0 TSval=1273127805 TSecr=3200778793
   13   0.508994   172.27.0.2 → 172.27.0.1   TCP 74 38752 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200779301 TSecr=0 WS=1024
   14   0.509023   172.27.0.1 → 172.27.0.2   TCP 74 8080 → 38752 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273128313 TSecr=3200779301 WS=1024
   15   0.509039   172.27.0.2 → 172.27.0.1   TCP 66 38752 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200779301 TSecr=1273128313
   16   0.509082   172.27.0.2 → 172.27.0.1   HTTP 141 GET / HTTP/1.1 
   17   0.509088   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38752 [ACK] Seq=1 Ack=76 Win=65536 Len=0 TSval=1273128313 TSecr=3200779301
   18   0.509475   172.27.0.1 → 172.27.0.2   TCP 275 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   19   0.509507   172.27.0.2 → 172.27.0.1   TCP 66 38752 → 8080 [ACK] Seq=76 Ack=210 Win=64512 Len=0 TSval=3200779302 TSecr=1273128314
   20   0.509534   172.27.0.1 → 172.27.0.2   HTTP 84 HTTP/1.1 200 OK  (text/html)
   21   0.509544   172.27.0.2 → 172.27.0.1   TCP 66 38752 → 8080 [ACK] Seq=76 Ack=228 Win=64512 Len=0 TSval=3200779302 TSecr=1273128314
   22   0.509553   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38752 [FIN, ACK] Seq=228 Ack=76 Win=65536 Len=0 TSval=1273128314 TSecr=3200779302
   23   0.509568   172.27.0.2 → 172.27.0.1   TCP 66 38752 → 8080 [FIN, ACK] Seq=76 Ack=229 Win=64512 Len=0 TSval=3200779302 TSecr=1273128314
   24   0.509571   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38752 [ACK] Seq=229 Ack=77 Win=65536 Len=0 TSval=1273128314 TSecr=3200779302
   25   1.014607   172.27.0.2 → 172.27.0.1   TCP 74 38758 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200779807 TSecr=0 WS=1024
   26   1.014627   172.27.0.1 → 172.27.0.2   TCP 74 8080 → 38758 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273128819 TSecr=3200779807 WS=1024
   27   1.014638   172.27.0.2 → 172.27.0.1   TCP 66 38758 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200779807 TSecr=1273128819
   28   1.014667   172.27.0.2 → 172.27.0.1   HTTP 141 GET / HTTP/1.1 
   29   1.014671   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38758 [ACK] Seq=1 Ack=76 Win=65536 Len=0 TSval=1273128819 TSecr=3200779807
   30   1.014953   172.27.0.1 → 172.27.0.2   TCP 275 HTTP/1.1 200 OK  [TCP segment of a reassembled PDU]
   31   1.014982   172.27.0.2 → 172.27.0.1   TCP 66 38758 → 8080 [ACK] Seq=76 Ack=210 Win=64512 Len=0 TSval=3200779807 TSecr=1273128819
   32   1.015015   172.27.0.1 → 172.27.0.2   HTTP 84 HTTP/1.1 200 OK  (text/html)
   33   1.015026   172.27.0.2 → 172.27.0.1   TCP 66 38758 → 8080 [ACK] Seq=76 Ack=228 Win=64512 Len=0 TSval=3200779807 TSecr=1273128819
   34   1.015034   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38758 [FIN, ACK] Seq=228 Ack=76 Win=65536 Len=0 TSval=1273128819 TSecr=3200779807
   35   1.015134   172.27.0.2 → 172.27.0.1   TCP 66 38758 → 8080 [FIN, ACK] Seq=76 Ack=229 Win=64512 Len=0 TSval=3200779807 TSecr=1273128819
   36   1.015161   172.27.0.1 → 172.27.0.2   TCP 66 8080 → 38758 [ACK] Seq=229 Ack=77 Win=65536 Len=0 TSval=1273128819 TSecr=3200779807
   37   1.522495   172.27.0.2 → 172.27.0.1   TCP 74 57562 → 8080 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3200780315 TSecr=0 WS=1024
   38   1.522516   172.27.0.1 → 172.27.0.2   TCP 74 8080 → 57562 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=1273129327 TSecr=3200780315 WS=1024
   39   1.522528   172.27.0.2 → 172.27.0.1   TCP 66 57562 → 8080 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3200780315 TSecr=1273129327
   40   1.522566   172.27.0.2 → 172.27.0.1   HTTP 141 GET / HTTP/1.1
… 36 more
```

</details>

## Mechanism: Port knocking with knockd (T1205.001)

**Who is who:** the knocking client is the lab's `generator` service (knock and ssh); the hidden server is the `victim` service (knockd watching eth0, iptables dropping TCP 22, sshd). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Client (knock, ssh)
  participant S as Server (knockd + iptables + sshd)
  C->>S: SYN :7000
  S-->>C: RST
  C->>S: SYN :8000
  S-->>C: RST
  C->>S: SYN :9000
  S-->>C: RST
  Note over S: knockd inserts ACCEPT for the client on 22
  C->>S: SYN :22
  S-->>C: SYN-ACK, ssh session
```

knockd sniffs the interface and, when one source sends SYNs to the configured ports in order within seq_timeout, runs a command (here an iptables rule) that opens the hidden port for that source. The knock client opens one non-blocking TCP connect per port and closes it at once, so each knock port sees one SYN, answered by RST or nothing. A detector keys on a short run of unanswered SYNs to distinct ports followed, within seconds, by a successful handshake from the same host on another port.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (curl, ssh)
  participant S as victim
  C->>S: 6 HTTP requests on 8080
  C->>S: SYN 22 retransmitted, no answer
```

### References

- [T1205.001 Port Knocking](https://attack.mitre.org/techniques/T1205/001/)
- [knockd.conf example](https://github.com/jvinet/knock/blob/master/knockd.conf)
- [knock.c](https://github.com/jvinet/knock/blob/master/src/knock.c)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 6},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.srcport == 22", "max": 0, "claim": "22 stays filtered"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport != 8080", "distinct": "tcp.dstport", "max": 1, "claim": "at most one closed or filtered port"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 76 frames (1..10000)
- PASS 'http.request' matches 6 frame(s), expected 6..∞
- PASS 'http' matches 12 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 1 && tcp.srcport == 22' matches 0 frame(s), expected 0..0 [claim: 22 stays filtered]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.dstport != 8080' matches 4 frame(s) with 1 distinct tcp.dstport value(s), expected 0..1 [claim: at most one closed or filtered port]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real knockd, knock client, iptables and OpenSSH
- **Server/client:** knockd 0.8 and knock client, iptables, OpenSSH 9.2, BusyBox httpd (Debian 12 packages) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/victim.sh` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-345-knockd-generator:latest` | `sha256:55f35af308b3` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-345-knockd-victim:latest` | `sha256:e80837a566ee` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `2f4e07df345131d2…` | same |
| [`gen.sh`](../gen.sh) | `802327b90e750b24…` | same |
| [`knockd.conf`](../knockd.conf) | `018db7d7fa318b96…` | same |
| [`victim.sh`](../victim.sh) | `aed7e8bb431422cd…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `41baaac0defca80d…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `0668b05efcb39b0a…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
ssh: connect to host victim port 22: Connection timed out
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-345-knockd`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
