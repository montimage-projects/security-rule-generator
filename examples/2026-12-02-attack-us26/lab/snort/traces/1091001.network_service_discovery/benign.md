# benign.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:24Z; regenerate with: cyberlab doc <lab> benign.pcap -->

10 HTTP requests from a Linux client at human pace and 3 retries to one closed port 1 s apart; rules 1091001, 1091002 and 1091003 stay silent.

| | |
|---|---|
| Mission | Produce a network-service-discovery trace (nmap SYN scan, nmap version scan, rsh remote-shell attempts) and a benign trace against one Linux host running a web server and rshd |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `1091001.network_service_discovery` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:34:11Z |
| Frames | 127 (ether, pcap) |
| Duration | 7.048983 seconds (first packet 2026-12-02 20:33:44.579609 UTC) |
| Size | 14026 bytes |
| SHA-256 | `6738a667fd61f9075d689549e7a2eeb95132280254627b650e7829fe48dbc598` |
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
  n0 -- "65 frames" --> n1
  n1 -- "62 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `b2:01:23:f6:17:83` | `generator` (built from `generator-image/`) | 65 | 62 | Docker, while the lab ran |
| Server | `172.22.0.1` | `ca:13:47:2e:cc:2a` | `victim` (built from `victim-image/`) | 62 | 65 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery (attack.mitre.org/techniques/T1046/, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) | Port Scanning (fetched 2026-12-02) |
| Other | — | no CVE (scanning exploits no vulnerability) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** nmap reference guide, port scanning techniques (nmap.org/book/man-port-scanning-techniques.html): SYN scan (-sS) of ports 1-1024 and a version scan (-sV) of the open ports; then BSD rsh login attempts as in rshd(8) (FreeBSD manual: privileged source port, NUL-terminated stderr port, local user, remote user, command) with guessed user names, the "remote shell attempts based on reconnaissance" of the task.

## What it contains

- **Protocol:** TCP (all ports 1-1024 probed); HTTP over TCP 80; rsh (BSD rcmd) over TCP 514
- **Made for:** snort-rule-generator (unattended): test_rule.sh --attack/--benign for sids 1091001, 1091002, 1091003; snort.sh probe stream_tcp
- **Mission scope:** network service discovery and remote-shell (rsh) attempts against one Linux host (HTTP 80 + in.rshd 514), for Snort 3 rules sids 1091001-1091003 (issue #91, T1046)
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1046 → attack.pcap, benign.pcap

### Exchange

30 of 127 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 42092 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /index.html?i=0 HTTP/1.1
  p1-->>p0: [6] 0.006 s TCP HTTP/1.0 200 OK
  p1-->>p0: [8] 0.006 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [13] 0.510 s TCP 42098 → 80 [SYN]
  p0->>p1: [16] 0.510 s HTTP GET /index.html?i=1 HTTP/1.1
  p1-->>p0: [18] 0.511 s TCP HTTP/1.0 200 OK
  p1-->>p0: [20] 0.511 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [25] 1.020 s TCP 42114 → 80 [SYN]
  p0->>p1: [28] 1.020 s HTTP GET /index.html?i=2 HTTP/1.1
  p1-->>p0: [30] 1.021 s TCP HTTP/1.0 200 OK
  p1-->>p0: [32] 1.021 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [37] 1.525 s TCP 42128 → 80 [SYN]
  p0->>p1: [40] 1.525 s HTTP GET /index.html?i=3 HTTP/1.1
  p1-->>p0: [42] 1.526 s TCP HTTP/1.0 200 OK
  p1-->>p0: [44] 1.526 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [49] 2.028 s TCP 42130 → 80 [SYN]
  p0->>p1: [52] 2.028 s HTTP GET /index.html?i=4 HTTP/1.1
  p1-->>p0: [54] 2.029 s TCP HTTP/1.0 200 OK
  p1-->>p0: [56] 2.030 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [62] 2.531 s TCP 42142 → 80 [SYN]
  p0->>p1: [65] 2.531 s HTTP GET /index.html?i=5 HTTP/1.1
  p1-->>p0: [67] 2.532 s TCP HTTP/1.0 200 OK
  p1-->>p0: [69] 2.532 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [74] 3.034 s TCP 42158 → 80 [SYN]
  p0->>p1: [77] 3.034 s HTTP GET /index.html?i=6 HTTP/1.1
  p1-->>p0: [79] 3.036 s TCP HTTP/1.0 200 OK
  p1-->>p0: [81] 3.036 s HTTP HTTP/1.0 200 OK  (text/html)
  p0->>p1: [86] 3.537 s TCP 42170 → 80 [SYN]
  p0->>p1: [89] 3.538 s HTTP GET /index.html?i=7 HTTP/1.1
  Note over p0,p1: 97 more frame(s) not drawn, 81 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7"]
  y-axis "frames"
  bar [12, 12, 12, 12, 13, 12, 12, 12, 12, 12, 2, 0, 2, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 107
  "HTTP" : 20
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:127 bytes:11970
  ip                                     frames:127 bytes:11970
    tcp                                  frames:127 bytes:11970
      http                               frames:20 bytes:2910
        data-text-lines                  frames:10 bytes:1010
          tcp.segments                   frames:10 bytes:1010
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                62 6336 bytes      65 5634 bytes     127 11 kB         0.000000000         7.0490
```

Packets (first 40 of 127) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 42092 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760669978 TSecr=0 WS=128
    2   0.000032   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42092 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077006617 TSecr=2760669978 WS=128
    3   0.000058   172.22.0.2 → 172.22.0.1   TCP 66 42092 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760669978 TSecr=4077006617
    4   0.000137   172.22.0.2 → 172.22.0.1   HTTP 190 GET /index.html?i=0 HTTP/1.1 
    5   0.000144   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42092 [ACK] Seq=1 Ack=125 Win=65152 Len=0 TSval=4077006617 TSecr=2760669978
    6   0.006357   172.22.0.1 → 172.22.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
    7   0.006408   172.22.0.2 → 172.22.0.1   TCP 66 42092 → 80 [ACK] Seq=125 Ack=186 Win=64128 Len=0 TSval=2760669984 TSecr=4077006623
    8   0.006464   172.22.0.1 → 172.22.0.2   HTTP 101 HTTP/1.0 200 OK  (text/html)
    9   0.006473   172.22.0.2 → 172.22.0.1   TCP 66 42092 → 80 [ACK] Seq=125 Ack=221 Win=64128 Len=0 TSval=2760669984 TSecr=4077006623
   10   0.006541   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42092 [FIN, ACK] Seq=221 Ack=125 Win=65152 Len=0 TSval=4077006623 TSecr=2760669984
   11   0.006815   172.22.0.2 → 172.22.0.1   TCP 66 42092 → 80 [FIN, ACK] Seq=125 Ack=222 Win=64128 Len=0 TSval=2760669984 TSecr=4077006623
   12   0.006835   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42092 [ACK] Seq=222 Ack=126 Win=65152 Len=0 TSval=4077006624 TSecr=2760669984
   13   0.509976   172.22.0.2 → 172.22.0.1   TCP 74 42098 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760670488 TSecr=0 WS=128
   14   0.509999   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42098 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077007127 TSecr=2760670488 WS=128
   15   0.510019   172.22.0.2 → 172.22.0.1   TCP 66 42098 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760670488 TSecr=4077007127
   16   0.510064   172.22.0.2 → 172.22.0.1   HTTP 190 GET /index.html?i=1 HTTP/1.1 
   17   0.510070   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42098 [ACK] Seq=1 Ack=125 Win=65152 Len=0 TSval=4077007127 TSecr=2760670488
   18   0.511062   172.22.0.1 → 172.22.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   19   0.511101   172.22.0.2 → 172.22.0.1   TCP 66 42098 → 80 [ACK] Seq=125 Ack=186 Win=64128 Len=0 TSval=2760670489 TSecr=4077007128
   20   0.511141   172.22.0.1 → 172.22.0.2   HTTP 101 HTTP/1.0 200 OK  (text/html)
   21   0.511150   172.22.0.2 → 172.22.0.1   TCP 66 42098 → 80 [ACK] Seq=125 Ack=221 Win=64128 Len=0 TSval=2760670489 TSecr=4077007128
   22   0.511202   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42098 [FIN, ACK] Seq=221 Ack=125 Win=65152 Len=0 TSval=4077007128 TSecr=2760670489
   23   0.518345   172.22.0.2 → 172.22.0.1   TCP 66 42098 → 80 [FIN, ACK] Seq=125 Ack=222 Win=64128 Len=0 TSval=2760670496 TSecr=4077007128
   24   0.518376   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42098 [ACK] Seq=222 Ack=126 Win=65152 Len=0 TSval=4077007135 TSecr=2760670496
   25   1.019504   172.22.0.2 → 172.22.0.1   TCP 74 42114 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760670997 TSecr=0 WS=128
   26   1.019537   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42114 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077007636 TSecr=2760670997 WS=128
   27   1.019562   172.22.0.2 → 172.22.0.1   TCP 66 42114 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760670997 TSecr=4077007636
   28   1.019619   172.22.0.2 → 172.22.0.1   HTTP 190 GET /index.html?i=2 HTTP/1.1 
   29   1.019627   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42114 [ACK] Seq=1 Ack=125 Win=65152 Len=0 TSval=4077007636 TSecr=2760670997
   30   1.020591   172.22.0.1 → 172.22.0.2   TCP 251 HTTP/1.0 200 OK  [TCP segment of a reassembled PDU]
   31   1.020637   172.22.0.2 → 172.22.0.1   TCP 66 42114 → 80 [ACK] Seq=125 Ack=186 Win=64128 Len=0 TSval=2760670998 TSecr=4077007637
   32   1.021060   172.22.0.1 → 172.22.0.2   HTTP 101 HTTP/1.0 200 OK  (text/html)
   33   1.021080   172.22.0.2 → 172.22.0.1   TCP 66 42114 → 80 [ACK] Seq=125 Ack=221 Win=64128 Len=0 TSval=2760670999 TSecr=4077007638
   34   1.021127   172.22.0.2 → 172.22.0.1   TCP 66 42114 → 80 [FIN, ACK] Seq=125 Ack=221 Win=64128 Len=0 TSval=2760670999 TSecr=4077007638
   35   1.021219   172.22.0.1 → 172.22.0.2   TCP 66 80 → 42114 [FIN, ACK] Seq=221 Ack=126 Win=65152 Len=0 TSval=4077007638 TSecr=2760670999
   36   1.021237   172.22.0.2 → 172.22.0.1   TCP 66 42114 → 80 [ACK] Seq=126 Ack=222 Win=64128 Len=0 TSval=2760670999 TSecr=4077007638
   37   1.525119   172.22.0.2 → 172.22.0.1   TCP 74 42128 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760671503 TSecr=0 WS=128
   38   1.525154   172.22.0.1 → 172.22.0.2   TCP 74 80 → 42128 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4077008142 TSecr=2760671503 WS=128
   39   1.525183   172.22.0.2 → 172.22.0.1   TCP 66 42128 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760671503 TSecr=4077008142
   40   1.525244   172.22.0.2 → 172.22.0.1   HTTP 190 GET /index.html?i=3 HTTP/1.1
… 87 more
```

</details>

## Mechanism: Network service discovery: nmap SYN and version scan, then rsh attempts

**Who is who:** the attacker (or client) is the lab `generator` service, running nmap and an rsh client (rsh-redone) or an ordinary HTTP client; the victim is the `victim` service, a Debian host with python3 http.server on 80 and in.rshd on 514 (openbsd-inetd). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap + rsh)
  participant V as Victim (Debian, http.server + in.rshd)
  loop ports 1-1024
    A->>V: SYN, window 1024, MSS only
    alt port closed
      V-->>A: RST/ACK, seq 0
    else port open
      V-->>A: SYN/ACK
    end
  end
  A->>V: version probes to 80 and 514
  loop 4 user names
    A->>V: rsh request from a privileged port
    V-->>A: Permission denied
  end
```

A SYN scan sends one raw SYN per port; nmap builds its probes with window 1024 and only an MSS option (tcpip.cc, nmap.h). Each closed port answers with RST/ACK and sequence number 0 (RFC 9293 3.10.7.1), so the scanner receives a burst of resets. After finding rsh open, the attacker tries BSD rsh logins (rshd(8): privileged source port, NUL-terminated stderr port, local user, remote user, command). A detector keys on the window-1024 SYN rate, the reset burst, and on any rsh request.

### In this trace

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Server
  loop 10 times
    C->>V: GET /index.html
  end
  loop 3 times, 1 s apart
    C->>V: connect to closed port 8081
    V-->>C: RST/ACK
  end
```

Real capture. Rules 1091001-1091003 stay silent.

### References

- [nmap reference guide: port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) — SYN scan and closed-port resets
- [nmap tcpip.cc](https://github.com/nmap/nmap/blob/master/tcpip.cc) — raw probe window 1024
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) — reset with SEQ=0 from a CLOSED port
- [FreeBSD rshd(8)](https://man.freebsd.org/cgi/man.cgi?query=rshd&sektion=8) — rsh request format
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery
- [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) — Port Scanning

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "http.request", "min": 10},
  {"filter": "http", "min": 1, "endpoints": 2},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "min": 3, "claim": "closed-port retries answered by RST (near miss)"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "window": 3, "max": 30, "claim": "under the rule 1091001 threshold"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "max": 0, "claim": "no nmap-style probe"},
  {"filter": "tcp.port == 514", "max": 0, "claim": "no rsh"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 127 frames (1..20000)
- PASS 'http.request' matches 10 frame(s), expected 10..∞
- PASS 'http' matches 20 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 3 frame(s), expected 3..∞ [claim: closed-port retries answered by RST (near miss)]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 3 frame(s), at most 3 in any 3 s window, expected 0..30 in 3 s [claim: under the rule 1091001 threshold]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 0 frame(s), expected 0..0 [claim: no nmap-style probe]
- PASS 'tcp.port == 514' matches 0 frame(s), expected 0..0 [claim: no rsh]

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

- **Generator:** lab — the rules key on rates (detection_filter) and on the real kernel's RST, and nmap and rsh are runnable
- **Server/client:** victim built from debian:12-slim (openbsd-inetd + rsh-redone-server for in.rshd, python3 http.server on 80); generator built from debian:12-slim (nmap, rsh-redone-client, python3)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091001-network-service-discovery-generator:latest` | `sha256:67390c1cad28` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091001-network-service-discovery-victim:latest` | `sha256:7affdb3c6386` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `debian:12-slim` | `` | — |  |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `1b4dd4543195a864…` | same |
| [`gen.sh`](../gen.sh) | `8ae0cc8e89aadf44…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `dd8a22702888c479…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `ec4a3cdbf2fa4e88…` | same |

Generator output (last 4 lines of [`benign.generator.log`](benign.generator.log)):

```text
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
closed port [Errno 111] Connection refused
done benign
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091001.network_service_discovery`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
