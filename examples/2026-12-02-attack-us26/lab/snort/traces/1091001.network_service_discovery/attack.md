# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:59:24Z; regenerate with: cyberlab doc <lab> attack.pcap -->

About 1000 nmap SYN probes (window 1024, MSS option only) to ports 1-1024, the victim's RST/ACK (seq 0) from each closed port, a version scan of the open ports, then 4 rsh attempts from privileged source ports; rule 1091001 (>30 RST/ACK seq 0 to one host in 3 s) fires; rule 1091002 (>20 SYN window 1024 in 2 s by_src) fires; rule 1091003 (rsh request from a privileged port) fires.

| | |
|---|---|
| Mission | Produce a network-service-discovery trace (nmap SYN scan, nmap version scan, rsh remote-shell attempts) and a benign trace against one Linux host running a web server and rshd |
| Standards | [T1046](https://attack.mitre.org/techniques/T1046/), [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) |
| Lab | `1091001.network_service_discovery` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:33:27Z |
| Frames | 2234 (ether, pcap) |
| Duration | 9.818868 seconds (first packet 2026-12-02 20:32:57.998071 UTC) |
| Size | 167274 bytes |
| SHA-256 | `9f6c72b68a19121155dcfe74a7f87c2f940b2575cd05dab904aa48c62401eab3` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.24.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.24.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.24.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.24.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "1122 frames" --> n1
  n1 -- "1112 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.24.0.2` | `66:c6:f5:f2:61:8e` | `generator` (built from `generator-image/`) | 1122 | 1112 | Docker, while the lab ran |
| Victim | `172.24.0.1` | `12:84:93:08:04:d9` | `victim` (built from `victim-image/`) | 1112 | 1122 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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
- **Requested:** 2026-12-02: attack run 1 failed its rsh expectations (debian:12-slim has no /etc/services, so rsh and inetd could not resolve "shell"); netbase added to both images, both traces regenerated.
- **Requested:** 2026-12-02: snort-rule-generator issue #91 T1046 → attack.pcap, benign.pcap

### Exchange

30 of 2234 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.24.0.2
  participant p1 as Victim<br/>172.24.0.1
  p0->>p1: [1] 0.000 s TCP 38695 → 587 [SYN]
  p1-->>p0: [2] 0.000 s TCP 587 → 38695 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 38695 → 554 [SYN]
  p1-->>p0: [4] 0.000 s TCP 554 → 38695 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 38695 → 199 [SYN]
  p1-->>p0: [6] 0.000 s TCP 199 → 38695 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 38695 → 22 [SYN]
  p1-->>p0: [8] 0.000 s TCP 22 → 38695 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 38695 → 113 [SYN]
  p1-->>p0: [10] 0.000 s TCP 113 → 38695 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 38695 → 445 [SYN]
  p1-->>p0: [12] 0.000 s TCP 445 → 38695 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 38695 → 256 [SYN]
  p1-->>p0: [14] 0.000 s TCP 256 → 38695 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 38695 → 135 [SYN]
  p1-->>p0: [16] 0.000 s TCP 135 → 38695 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 38695 → 80 [SYN]
  p0->>p1: [19] 0.000 s TCP 38695 → 80 [RST]
  p0->>p1: [20] 0.000 s TCP 38695 → 443 [SYN]
  p1-->>p0: [21] 0.000 s TCP 443 → 38695 [RST, ACK]
  p0->>p1: [22] 0.000 s TCP 38695 → 995 [SYN]
  p1-->>p0: [23] 0.000 s TCP 995 → 38695 [RST, ACK]
  p0->>p1: [24] 0.000 s TCP 38695 → 993 [SYN]
  p1-->>p0: [25] 0.000 s TCP 993 → 38695 [RST, ACK]
  p0->>p1: [26] 0.000 s TCP 38695 → 143 [SYN]
  p1-->>p0: [27] 0.000 s TCP 143 → 38695 [RST, ACK]
  p0->>p1: [28] 0.000 s TCP 38695 → 111 [SYN]
  p1-->>p0: [29] 0.000 s TCP 111 → 38695 [RST, ACK]
  p0->>p1: [30] 0.000 s TCP 38695 → 110 [SYN]
  p1-->>p0: [31] 0.000 s TCP 110 → 38695 [RST, ACK]
  Note over p0,p1: 2204 more frame(s) not drawn, 122 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5"]
  y-axis "frames"
  bar [2057, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 114, 0, 18, 0, 18, 0, 18]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 2205
  "HTTP" : 16
  "RSH" : 13
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:2234 bytes:131506
  ip                                     frames:2234 bytes:131506
    tcp                                  frames:2234 bytes:131506
      http                               frames:16 bytes:3725
        data-text-lines                  frames:8 bytes:2030
          tcp.segments                   frames:8 bytes:2030
      rsh                                frames:13 bytes:1054
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.24.0.2           <-> 172.24.0.1              1112 64 kB        1122 67 kB        2234 131 kB        0.000000000         9.8189
```

Packets (first 40 of 2234) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 587 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    2   0.000038   172.24.0.1 → 172.24.0.2   TCP 54 587 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000063   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 554 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    4   0.000071   172.24.0.1 → 172.24.0.2   TCP 54 554 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000087   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 199 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    6   0.000095   172.24.0.1 → 172.24.0.2   TCP 54 199 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000109   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 22 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
    8   0.000115   172.24.0.1 → 172.24.0.2   TCP 54 22 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000129   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 113 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   10   0.000136   172.24.0.1 → 172.24.0.2   TCP 54 113 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000150   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 445 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   12   0.000156   172.24.0.1 → 172.24.0.2   TCP 54 445 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000170   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 256 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   14   0.000176   172.24.0.1 → 172.24.0.2   TCP 54 256 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000190   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 135 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   16   0.000197   172.24.0.1 → 172.24.0.2   TCP 54 135 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000211   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 80 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   18   0.000229   172.24.0.1 → 172.24.0.2   TCP 58 80 → 38695 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0 MSS=1460
   19   0.000241   172.24.0.2 → 172.24.0.1   TCP 54 38695 → 80 [RST] Seq=1 Win=0 Len=0
   20   0.000255   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 443 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   21   0.000262   172.24.0.1 → 172.24.0.2   TCP 54 443 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   22   0.000327   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 995 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   23   0.000334   172.24.0.1 → 172.24.0.2   TCP 54 995 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   24   0.000355   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 993 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   25   0.000361   172.24.0.1 → 172.24.0.2   TCP 54 993 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   26   0.000379   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 143 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   27   0.000385   172.24.0.1 → 172.24.0.2   TCP 54 143 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   28   0.000400   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 111 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   29   0.000408   172.24.0.1 → 172.24.0.2   TCP 54 111 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   30   0.000422   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 110 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   31   0.000428   172.24.0.1 → 172.24.0.2   TCP 54 110 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   32   0.000441   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 139 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   33   0.000447   172.24.0.1 → 172.24.0.2   TCP 54 139 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   34   0.000460   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 21 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   35   0.000466   172.24.0.1 → 172.24.0.2   TCP 54 21 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000480   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 23 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   37   0.000486   172.24.0.1 → 172.24.0.2   TCP 54 23 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000499   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 53 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
   39   0.000506   172.24.0.1 → 172.24.0.2   TCP 54 53 → 38695 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   40   0.000519   172.24.0.2 → 172.24.0.1   TCP 58 38695 → 25 [SYN] Seq=0 Win=1024 Len=0 MSS=1460
… 2194 more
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
  participant A as Attacker
  participant V as Victim
  A->>V: 1024 SYN probes in about 1 s
  V-->>A: about 1000 RST/ACK
  A->>V: version scan of 80 and 514
  A->>V: 4 rsh requests (root, admin, oracle, test)
```

Real capture. Rules 1091001, 1091002 and 1091003 fire.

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
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "min": 1000, "claim": "nmap SYN probes with window 1024 (nmap tcpip.cc)"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "distinct": "tcp.dstport", "min": 1000, "claim": "ports 1-1024"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024", "window": 2, "min": 21, "claim": ">20 probes in 2 s (rule 1091002 threshold)"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "min": 900, "claim": "RST/ACK with seq 0 from closed ports (RFC 9293 3.10.7.1)"},
  {"filter": "tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0", "window": 3, "min": 31, "claim": ">30 closed-port resets in 3 s (rule 1091001 threshold)"},
  {"filter": "tcp.dstport == 514 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.srcport < 1024", "min": 4, "claim": "rsh attempts from privileged source ports"},
  {"filter": "tcp.dstport == 514 && tcp.payload contains \"root\"", "min": 1, "claim": "rsh request naming user root"},
  {"filter": "http.request", "min": 1, "claim": "version scan touches the web server"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 2234 frames (1..20000)
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 1026 frame(s), expected 1000..∞ [claim: nmap SYN probes with window 1024 (nmap tcpip.cc)]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 1026 frame(s) with 1024 distinct tcp.dstport value(s), expected 1000..∞ [claim: ports 1-1024]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.window_size_value == 1024' matches 1026 frame(s), at most 1026 in any 2 s window, expected 21..∞ in 2 s [claim: >20 probes in 2 s (rule 1091002 threshold)]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 1021 frame(s), expected 900..∞ [claim: RST/ACK with seq 0 from closed ports (RFC 9293 3.10.7.1)]
- PASS 'tcp.flags.reset == 1 && tcp.flags.ack == 1 && tcp.seq_raw == 0' matches 1021 frame(s), at most 1021 in any 3 s window, expected 31..∞ in 3 s [claim: >30 closed-port resets in 3 s (rule 1091001 threshold)]
- PASS 'tcp.dstport == 514 && tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.srcport < 1024' matches 4 frame(s), expected 4..∞ [claim: rsh attempts from privileged source ports]
- PASS 'tcp.dstport == 514 && tcp.payload contains "root"' matches 4 frame(s), expected 1..∞ [claim: rsh request naming user root]
- PASS 'http.request' matches 8 frame(s), expected 1..∞ [claim: version scan touches the web server]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 10 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rules key on rates (detection_filter) and on the real kernel's RST, and nmap and rsh are runnable
- **Server/client:** victim built from debian:12-slim (openbsd-inetd + rsh-redone-server for in.rshd, python3 http.server on 80); generator built from debian:12-slim (nmap, rsh-redone-client, python3)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `victim-image/Dockerfile` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091001-network-service-discovery-victim:latest` | `sha256:74c57a25964e` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-1091001-network-service-discovery-generator:latest` | `sha256:974ee11a1704` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
80/tcp  open  http       SimpleHTTPServer 0.6 (Python 3.11.2)
514/tcp open  tcpwrapped
MAC Address: 12:84:93:08:04:D9 (Unknown)

Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .
Nmap done: 1 IP address (1 host up) scanned in 6.64 seconds
Authentication failure
rsh root exit 0
Authentication failure
rsh admin exit 0
Authentication failure
rsh oracle exit 0
Authentication failure
rsh test exit 0
done attack
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091001.network_service_discovery`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
