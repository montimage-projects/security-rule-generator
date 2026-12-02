# attack.pcap

<!-- Written by cyberlab 1.5.0 on 2026-12-02T20:32:17Z; regenerate with: cyberlab doc <lab> attack.pcap -->

10 emulated LOIC threads, about 1500 small segments per second for 1.5 s; rule 277: 200 small client segments in one second on one connection pair with almost no reply data, fires; rule 278: default message "U dun goofed" in the payload, fires.

| | |
|---|---|
| Mission | LOIC TCP flood against one server port, and normal browser page loads plus an upload to the same server, for MMT rules 277 and 278 |
| Standards | [T1498.001](https://attack.mitre.org/techniques/T1498/001/), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [CAPEC-482](https://capec.mitre.org/data/definitions/482.html), [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) |
| Lab | `277.loic_tcp_flood` |
| Origin | **lab capture** |
| Created | 2026-12-02T20:30:33Z |
| Frames | 3580 (ether, pcap) |
| Duration | 1.480649 second (first packet 2026-12-02 20:30:21.302377 UTC) |
| Size | 324890 bytes |
| SHA-256 | `d466e66932be49c914c578f71437cdf295a3251a961ed4f88dcdc4fd3f029090` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.5.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, `python:3.12-slim`) attacks **Victim `172.22.0.1`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>python:3.12-slim"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "2378 frames" --> n1
  n1 -- "1202 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `6a:a1:6c:bb:98:d9` | `generator` (`python:3.12-slim`) | 2378 | 1202 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `02:14:b5:c7:e2:a7` | `victim` (`nginx:1.27-alpine`) | 1202 | 2378 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Network Denial of Service: Direct Network Flood (attack.mitre.org, fetched 2026-12-02) |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding |
| Attack pattern (CAPEC) | [CAPEC-482](https://capec.mitre.org/data/definitions/482.html) | TCP Flood |
| Attack pattern (CAPEC) | [CAPEC-469](https://capec.mitre.org/data/definitions/469.html) | HTTP DoS (capec.mitre.org, fetched 2026-12-02) |
| Other | — | no CVE (a flood exploits nothing) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC source, NewEraCracker/LOIC master src/XXPFlooder.cs and the frmMain.Designer.cs defaults (https://github.com/NewEraCracker/LOIC) → a Python thread per LOIC thread opens one connection and repeats send("U dun goofed"), sleep Delay+1 ms, reconnecting when the server closes. Departure: an emulator, not the WinForms binary; speed slider 5 instead of 0 so 1.5 s of flood stays under 1 MB

## What it contains

- **Protocol:** TCP 80 (raw text, not HTTP: LOIC writes its message into the socket)
- **Made for:** mmt-rule-generator (issue #91 attack-us26 benchmark): test_rule.sh --attack/--benign for rules 277 and 278, probe_attrs.sh on tcp.p_payload tcp.payload_len
- **Mission scope:** LOIC TCP flooding (XXPFlooder, TCP mode) against an nginx victim on port 80, for mmt-security flood rules (issue #91, T1498.001 TCP)
- **Requested:** 2026-12-02: issue #91 T1498.001 TCP flood rules 277/278 need LOIC TCP traces → attack.pcap, benign.pcap

### Exchange

30 of 3580 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 35714 → 80 [SYN]
  p0->>p1: [4] 0.001 s TCP 35722 → 80 [SYN]
  p0->>p1: [7] 0.001 s TCP 35714 → 80 [PSH, ACK]
  p0->>p1: [8] 0.001 s TCP 35734 → 80 [SYN]
  p1-->>p0: [12] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [15] 0.001 s TCP 35722 → 80 [PSH, ACK]
  p0->>p1: [16] 0.001 s TCP 35746 → 80 [SYN]
  p0->>p1: [20] 0.001 s TCP 35734 → 80 [PSH, ACK]
  p1-->>p0: [22] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [24] 0.001 s TCP 35750 → 80 [SYN]
  p1-->>p0: [28] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [31] 0.001 s TCP 35766 → 80 [SYN]
  p0->>p1: [33] 0.001 s TCP 35774 → 80 [SYN]
  p0->>p1: [37] 0.001 s TCP 35750 → 80 [PSH, ACK]
  p0->>p1: [39] 0.001 s TCP 35774 → 80 [PSH, ACK]
  p1-->>p0: [41] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p1-->>p0: [44] 0.001 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [47] 0.002 s TCP 35766 → 80 [PSH, ACK]
  p1-->>p0: [49] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [52] 0.002 s TCP 35746 → 80 [PSH, ACK]
  p1-->>p0: [54] 0.002 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [57] 0.002 s TCP 35780 → 80 [SYN]
  p0->>p1: [60] 0.003 s TCP 35780 → 80 [PSH, ACK]
  p0->>p1: [62] 0.003 s TCP 35788 → 80 [SYN]
  p1-->>p0: [65] 0.003 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [68] 0.005 s TCP 35788 → 80 [PSH, ACK]
  p1-->>p0: [70] 0.005 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [73] 0.006 s TCP 35790 → 80 [SYN]
  p0->>p1: [76] 0.006 s TCP 35790 → 80 [PSH, ACK]
  p1-->>p0: [78] 0.006 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  Note over p0,p1: 3550 more frame(s) not drawn, 1212 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3", "1.35", "1.4", "1.45"]
  y-axis "frames"
  bar [178, 119, 119, 118, 120, 120, 120, 112, 118, 123, 115, 119, 122, 121, 121, 122, 115, 108, 118, 118, 116, 118, 120, 120, 123, 126, 122, 120, 120, 69]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 3570
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:3580 bytes:267586
  ip                                     frames:3580 bytes:267586
    tcp                                  frames:3580 bytes:267586
      http                               frames:10 bytes:3750
        data-text-lines                  frames:10 bytes:3750
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1              1202 82 kB        2378 185 kB       3580 267 kB        0.000000000         1.4806
```

Packets (first 40 of 3580) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 35714 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466700 TSecr=0 WS=128
    2   0.000048   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35714 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803339 TSecr=2760466700 WS=128
    3   0.000081   172.22.0.2 → 172.22.0.1   TCP 66 35714 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466701 TSecr=4076803339
    4   0.000532   172.22.0.2 → 172.22.0.1   TCP 74 35722 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466701 TSecr=0 WS=128
    5   0.000566   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35722 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803340 TSecr=2760466701 WS=128
    6   0.000597   172.22.0.2 → 172.22.0.1   TCP 66 35722 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466701 TSecr=4076803340
    7   0.000600   172.22.0.2 → 172.22.0.1   TCP 78 35714 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760466701 TSecr=4076803339 [TCP segment of a reassembled PDU]
    8   0.000614   172.22.0.2 → 172.22.0.1   TCP 74 35734 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466701 TSecr=0 WS=128
    9   0.000625   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35714 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076803340 TSecr=2760466701
   10   0.000637   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35734 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803340 TSecr=2760466701 WS=128
   11   0.000661   172.22.0.2 → 172.22.0.1   TCP 66 35734 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466701 TSecr=4076803340
   12   0.000752   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   13   0.000775   172.22.0.2 → 172.22.0.1   TCP 66 35714 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760466701 TSecr=4076803340
   14   0.000792   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35714 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076803340 TSecr=2760466701
   15   0.000948   172.22.0.2 → 172.22.0.1   TCP 78 35722 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760466701 TSecr=4076803340 [TCP segment of a reassembled PDU]
   16   0.000963   172.22.0.2 → 172.22.0.1   TCP 74 35746 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466701 TSecr=0 WS=128
   17   0.000967   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35722 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076803340 TSecr=2760466701
   18   0.000983   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35746 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803340 TSecr=2760466701 WS=128
   19   0.001003   172.22.0.2 → 172.22.0.1   TCP 66 35746 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466701 TSecr=4076803340
   20   0.001020   172.22.0.2 → 172.22.0.1   TCP 78 35734 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760466701 TSecr=4076803340 [TCP segment of a reassembled PDU]
   21   0.001033   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35734 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076803340 TSecr=2760466701
   22   0.001103   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   23   0.001122   172.22.0.2 → 172.22.0.1   TCP 66 35722 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760466702 TSecr=4076803341
   24   0.001128   172.22.0.2 → 172.22.0.1   TCP 74 35750 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466702 TSecr=0 WS=128
   25   0.001140   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35750 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803341 TSecr=2760466702 WS=128
   26   0.001140   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35722 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076803341 TSecr=2760466702
   27   0.001152   172.22.0.2 → 172.22.0.1   TCP 66 35750 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466702 TSecr=4076803341
   28   0.001243   172.22.0.1 → 172.22.0.2   HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   29   0.001254   172.22.0.2 → 172.22.0.1   TCP 66 35734 → 80 [ACK] Seq=13 Ack=310 Win=64128 Len=0 TSval=2760466702 TSecr=4076803341
   30   0.001266   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35734 [FIN, ACK] Seq=310 Ack=13 Win=65152 Len=0 TSval=4076803341 TSecr=2760466702
   31   0.001268   172.22.0.2 → 172.22.0.1   TCP 74 35766 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466702 TSecr=0 WS=128
   32   0.001285   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35766 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803341 TSecr=2760466702 WS=128
   33   0.001288   172.22.0.2 → 172.22.0.1   TCP 74 35774 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2760466702 TSecr=0 WS=128
   34   0.001302   172.22.0.1 → 172.22.0.2   TCP 74 80 → 35774 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4076803341 TSecr=2760466702 WS=128
   35   0.001304   172.22.0.2 → 172.22.0.1   TCP 66 35766 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466702 TSecr=4076803341
   36   0.001318   172.22.0.2 → 172.22.0.1   TCP 66 35774 → 80 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2760466702 TSecr=4076803341
   37   0.001324   172.22.0.2 → 172.22.0.1   TCP 78 35750 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760466702 TSecr=4076803341 [TCP segment of a reassembled PDU]
   38   0.001334   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35750 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076803341 TSecr=2760466702
   39   0.001376   172.22.0.2 → 172.22.0.1   TCP 78 35774 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64256 Len=12 TSval=2760466702 TSecr=4076803341 [TCP segment of a reassembled PDU]
   40   0.001383   172.22.0.1 → 172.22.0.2   TCP 66 80 → 35774 [ACK] Seq=1 Ack=13 Win=65152 Len=0 TSval=4076803341 TSecr=2760466702
… 3540 more
```

</details>

## Mechanism: LOIC TCP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, one connection each
    A->>V: SYN, handshake
    loop until the server closes, for 1.5 s
      A->>V: "U dun goofed", one small segment
      Note over A: sleep Delay+1 ms
    end
    Note over A,V: nginx would answer 400 and close after its header buffer fills, and the thread would reconnect, but 1.5 s of junk (about 2.8 KB per connection) stays under that, so this trace holds 10 connections
  end
```

LOIC's TCP mode opens one connection per thread and writes the message box text (default "U dun goofed", optionally with 6 random capital letters) into it in a tight loop with Nagle off, so every write is one small segment; when the server closes, the thread opens a new connection. What a detector keys on: a stream of tiny client segments on one connection with almost no data coming back (rule 277: 200 segments of at most 128 bytes per second per client, server and port, with replies under 1 in 20), and the default message itself (rule 278). The lab emulates the C# loop in Python; the speed slider is set to 5 so 1.5 s of traffic fits under 1 MB.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 threads, one connection each
    A->>V: SYN, handshake
    loop until the server closes, for 1.5 s
      A->>V: "U dun goofed", one small segment
      Note over A: sleep Delay+1 ms
    end
    Note over A,V: nginx would answer 400 and close after its header buffer fills, and the thread would reconnect, but 1.5 s of junk (about 2.8 KB per connection) stays under that, so this trace holds 10 connections
  end
```

Real capture of the emulator against a real server.

### References

- [LOIC XXPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs) — the per-thread TCP/UDP loop
- [LOIC frmMain.Designer.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs) — defaults: message "U dun goofed", 10 threads
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.payload contains \"U dun goofed\"", "min": 1000, "claim": "the default LOIC message repeated"},
  {"filter": "tcp.len > 0 && tcp.len <= 64 && tcp.dstport == 80", "min": 300, "window": 1, "claim": "more than 300 small client segments within one second, above rule 277's 200"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "min": 10, "claim": "at least one connection per thread"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 3580 frames (1..20000)
- PASS 'tcp.payload contains "U dun goofed"' matches 2338 frame(s), expected 1000..∞ [claim: the default LOIC message repeated]
- PASS 'tcp.len > 0 && tcp.len <= 64 && tcp.dstport == 80' matches 2338 frame(s), at most 1592 in any 1 s window, expected 300..∞ in 1 s [claim: more than 300 small client segments within one second, above rule 277's 200]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 10 frame(s), expected 10..∞ [claim: at least one connection per thread]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — rule 277 counts segments per second, so it needs a real TCP stack (segmenting, Nagle off, ACK pacing) and a real server that closes the connection
- **Server/client:** nginx:1.27-alpine victim; python:3.12-slim generator running loic_emu.py (stdlib)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 65536 --immediate-mode -U -w /cap/attack.pcap tcp port 80` (network of `service:victim`) |
| generator | `python:3.12-slim` | `sh /lab/gen.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_web.py`](../benign_web.py) | `bb1a3cabcf9e48fe…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `8bcb6021a300e17e…` | same |
| [`gen.sh`](../gen.sh) | `939bec65d719df96…` | same |
| [`loic_emu.py`](../loic_emu.py) | `1ad71d2825a5044f…` | same |
| [`nginx.conf`](../nginx.conf) | `aa423416df5a3f0a…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
loic_emu tcp: 10 threads, delay 5, 1.5 s: sent 2338, connections 10, failed 0
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.5.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`277.loic_tcp_flood`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
