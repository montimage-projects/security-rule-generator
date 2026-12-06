# tcp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T23:10:45Z; regenerate with: cyberlab doc <lab> tcp.pcap -->

Many TCP connect-flood connections to the victim on port 80, each carrying the "Low Orbit Ion Cannon" signature in its payload, from one source.

| | |
|---|---|
| Mission | produce lab captures of LOIC's documented TCP/UDP/HTTP flood wire behaviour as a clean-room reimplementation, not the real tool |
| Standards | [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1498.001](https://attack.mitre.org/techniques/T1498/001/) |
| Lab | `loic` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:10:44Z |
| Frames | 960 (ether, pcap) |
| Duration | 3.648832 seconds (first packet 2026-12-05 23:10:26.197467 UTC) |
| Size | 122544 bytes |
| SHA-256 | `431446e7fa7f9f5e6e61873ff677c4796dfca54dae6ad09224cdae81634b0acd` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.3`** (lab service `generator`, `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) talks to **Server `198.51.100.2`** (lab service `victim`, `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.3<br/>service generator<br/>python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"]
    n1["Server<br/>198.51.100.2<br/>service victim<br/>nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"]
  end
  n0 -- "600 frames" --> n1
  n1 -- "360 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `f2:0c:4e:37:ca:da` | `generator` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 600 | 360 | Docker, while the lab ran |
| Server | `198.51.100.2` | `d2:bf:fb:b6:88:94` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 360 | 600 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `198.51.100.2` (`victim`), `198.51.100.3` (`generator`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| Weakness (CWE) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | Uncontrolled Resource Consumption (chosen by description) |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | Flooding (chosen by description) |
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Service Exhaustion Flood (TCP/HTTP floods, chosen by description) |
| ATT&CK technique | [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Direct Network Flood (UDP flood, chosen by description). |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** LOIC's documented flood modes (behavioural reference: the public Praetox/NewEraCracker LOIC source and its "TCP / UDP message" and HTTP flood options, not build provenance) → this lab reimplements only those wire behaviours in Python: a TCP connect flood and a UDP datagram flood that both carry LOIC's configurable signature message (marker: the tool's own name "Low Orbit Ion Cannon"), and an HTTP GET flood that carries the same marker as a query-string token. It never builds or runs the real LOIC binary, which is a Windows GUI tool whose only unattended interface is HIVEMIND IRC C2 (out of scope, references/safety.md).

## What it contains

- **Protocol:** cleartext HTTP/1.1 and raw TCP over TCP port 80; raw UDP datagrams to UDP port 80.
- **Made for:** montimage-projects/security-rule-generator DDoS and flood rules that key on LOIC's signature message payload and its per-mode flood shape, so a rule can be checked against LOIC-flavoured traffic (not only the generic ddos-multi-source flood).
- **Mission scope:** LOIC (Low Orbit Ion Cannon) TCP connect flood, UDP datagram flood and HTTP GET flood against one nginx victim on an internal TEST-NET Docker network, as a clean-room Python reimplementation of the documented wire behaviour; for a DDoS/flood detection rule.
- **Requested:** 2026-12-04: initial tcp, udp, http and benign traces for issue #54 (clean-room LOIC reimplementation)

### Exchange

30 of 960 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 53194 → 80 [SYN]
  p0->>p1: [4] 0.000 s TCP 53194 → 80 [PSH, ACK]
  p1-->>p0: [7] 0.000 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [8] 0.000 s TCP 53194 → 80 [RST]
  p0->>p1: [9] 0.030 s TCP 53202 → 80 [SYN]
  p0->>p1: [12] 0.031 s TCP 53202 → 80 [PSH, ACK]
  p1-->>p0: [15] 0.031 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [16] 0.031 s TCP 53202 → 80 [RST]
  p0->>p1: [17] 0.061 s TCP 53206 → 80 [SYN]
  p0->>p1: [20] 0.061 s TCP 53206 → 80 [PSH, ACK]
  p1-->>p0: [23] 0.061 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [24] 0.062 s TCP 53206 → 80 [RST]
  p0->>p1: [25] 0.092 s TCP 53210 → 80 [SYN]
  p0->>p1: [28] 0.092 s TCP 53210 → 80 [PSH, ACK]
  p1-->>p0: [31] 0.092 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [32] 0.092 s TCP 53210 → 80 [RST]
  p0->>p1: [33] 0.123 s TCP 53212 → 80 [SYN]
  p0->>p1: [36] 0.123 s TCP 53212 → 80 [PSH, ACK]
  p1-->>p0: [39] 0.123 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [40] 0.123 s TCP 53212 → 80 [RST]
  p0->>p1: [41] 0.153 s TCP 53228 → 80 [SYN]
  p0->>p1: [44] 0.154 s TCP 53228 → 80 [PSH, ACK]
  p1-->>p0: [47] 0.154 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [48] 0.154 s TCP 53228 → 80 [RST]
  p0->>p1: [49] 0.184 s TCP 53238 → 80 [SYN]
  p0->>p1: [52] 0.184 s TCP 53238 → 80 [PSH, ACK]
  p1-->>p0: [55] 0.184 s HTTP HTTP/1.1 400 Bad Request  (text/html)
  p0->>p1: [56] 0.184 s TCP 53238 → 80 [RST]
  p0->>p1: [57] 0.215 s TCP 53240 → 80 [SYN]
  p0->>p1: [60] 0.215 s TCP 53240 → 80 [PSH, ACK]
  Note over p0,p1: 930 more frame(s) not drawn, 480 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6"]
  y-axis "frames"
  bar [56, 56, 48, 56, 48, 56, 48, 56, 48, 56, 48, 56, 48, 56, 48, 56, 48, 56, 16]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 840
  "HTTP" : 120
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:960 bytes:107160
  ip                                     frames:960 bytes:107160
    tcp                                  frames:960 bytes:107160
      http                               frames:120 bytes:45000
        data-text-lines                  frames:120 bytes:45000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2             360 61 kB         600 45 kB         960 107 kB        0.000000000         3.6488
```

Packets (first 40 of 960) (`tshark -n -r tcp.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 53194 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852762082 TSecr=0 WS=1024
    2   0.000013 198.51.100.2 → 198.51.100.3 TCP 74 80 → 53194 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638712344 TSecr=3852762082 WS=1024
    3   0.000022 198.51.100.3 → 198.51.100.2 TCP 66 53194 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852762082 TSecr=3638712344
    4   0.000045 198.51.100.3 → 198.51.100.2 TCP 118 53194 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=52 TSval=3852762082 TSecr=3638712344
    5   0.000048 198.51.100.2 → 198.51.100.3 TCP 66 80 → 53194 [ACK] Seq=1 Ack=53 Win=65536 Len=0 TSval=3638712344 TSecr=3852762082
    6   0.000055 198.51.100.3 → 198.51.100.2 TCP 66 53194 → 80 [FIN, ACK] Seq=53 Ack=1 Win=64512 Len=0 TSval=3852762082 TSecr=3638712344
    7   0.000130 198.51.100.2 → 198.51.100.3 HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
    8   0.000145 198.51.100.3 → 198.51.100.2 TCP 54 53194 → 80 [RST] Seq=54 Win=0 Len=0
    9   0.030492 198.51.100.3 → 198.51.100.2 TCP 74 53202 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852762113 TSecr=0 WS=1024
   10   0.030508 198.51.100.2 → 198.51.100.3 TCP 74 80 → 53202 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638712375 TSecr=3852762113 WS=1024
   11   0.030518 198.51.100.3 → 198.51.100.2 TCP 66 53202 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852762113 TSecr=3638712375
   12   0.030543 198.51.100.3 → 198.51.100.2 TCP 118 53202 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=52 TSval=3852762113 TSecr=3638712375
   13   0.030545 198.51.100.2 → 198.51.100.3 TCP 66 80 → 53202 [ACK] Seq=1 Ack=53 Win=65536 Len=0 TSval=3638712375 TSecr=3852762113
   14   0.030553 198.51.100.3 → 198.51.100.2 TCP 66 53202 → 80 [FIN, ACK] Seq=53 Ack=1 Win=64512 Len=0 TSval=3852762113 TSecr=3638712375
   15   0.030627 198.51.100.2 → 198.51.100.3 HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   16   0.030652 198.51.100.3 → 198.51.100.2 TCP 54 53202 → 80 [RST] Seq=54 Win=0 Len=0
   17   0.061309 198.51.100.3 → 198.51.100.2 TCP 74 53206 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852762144 TSecr=0 WS=1024
   18   0.061355 198.51.100.2 → 198.51.100.3 TCP 74 80 → 53206 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638712406 TSecr=3852762144 WS=1024
   19   0.061373 198.51.100.3 → 198.51.100.2 TCP 66 53206 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852762144 TSecr=3638712406
   20   0.061414 198.51.100.3 → 198.51.100.2 TCP 118 53206 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=52 TSval=3852762144 TSecr=3638712406
   21   0.061422 198.51.100.2 → 198.51.100.3 TCP 66 80 → 53206 [ACK] Seq=1 Ack=53 Win=65536 Len=0 TSval=3638712406 TSecr=3852762144
   22   0.061436 198.51.100.3 → 198.51.100.2 TCP 66 53206 → 80 [FIN, ACK] Seq=53 Ack=1 Win=64512 Len=0 TSval=3852762144 TSecr=3638712406
   23   0.061492 198.51.100.2 → 198.51.100.3 HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   24   0.061514 198.51.100.3 → 198.51.100.2 TCP 54 53206 → 80 [RST] Seq=54 Win=0 Len=0
   25   0.092079 198.51.100.3 → 198.51.100.2 TCP 74 53210 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852762174 TSecr=0 WS=1024
   26   0.092105 198.51.100.2 → 198.51.100.3 TCP 74 80 → 53210 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638712437 TSecr=3852762174 WS=1024
   27   0.092123 198.51.100.3 → 198.51.100.2 TCP 66 53210 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852762175 TSecr=3638712437
   28   0.092164 198.51.100.3 → 198.51.100.2 TCP 118 53210 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=52 TSval=3852762175 TSecr=3638712437
   29   0.092170 198.51.100.2 → 198.51.100.3 TCP 66 80 → 53210 [ACK] Seq=1 Ack=53 Win=65536 Len=0 TSval=3638712437 TSecr=3852762175
   30   0.092185 198.51.100.3 → 198.51.100.2 TCP 66 53210 → 80 [FIN, ACK] Seq=53 Ack=1 Win=64512 Len=0 TSval=3852762175 TSecr=3638712437
   31   0.092365 198.51.100.2 → 198.51.100.3 HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   32   0.092408 198.51.100.3 → 198.51.100.2 TCP 54 53210 → 80 [RST] Seq=54 Win=0 Len=0
   33   0.122644 198.51.100.3 → 198.51.100.2 TCP 74 53212 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852762205 TSecr=0 WS=1024
   34   0.122669 198.51.100.2 → 198.51.100.3 TCP 74 80 → 53212 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638712467 TSecr=3852762205 WS=1024
   35   0.122685 198.51.100.3 → 198.51.100.2 TCP 66 53212 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852762205 TSecr=3638712467
   36   0.122722 198.51.100.3 → 198.51.100.2 TCP 118 53212 → 80 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=52 TSval=3852762205 TSecr=3638712467
   37   0.122728 198.51.100.2 → 198.51.100.3 TCP 66 80 → 53212 [ACK] Seq=1 Ack=53 Win=65536 Len=0 TSval=3638712467 TSecr=3852762205
   38   0.122743 198.51.100.3 → 198.51.100.2 TCP 66 53212 → 80 [FIN, ACK] Seq=53 Ack=1 Win=64512 Len=0 TSval=3852762205 TSecr=3638712467
   39   0.122877 198.51.100.2 → 198.51.100.3 HTTP 375 HTTP/1.1 400 Bad Request  (text/html)
   40   0.122902 198.51.100.3 → 198.51.100.2 TCP 54 53212 → 80 [RST] Seq=54 Win=0 Len=0
… 920 more
```

</details>

## Mechanism: LOIC TCP/UDP/HTTP flood wire behaviour (clean-room reimplementation)

**Who is who:** the attacker is the lab's `generator` service, a Python reimplementation of LOIC's
documented flood behaviour; the victim is the lab's `victim` service, nginx answering on TCP port 80,
with a small UDP `sink` sidecar in the victim's network namespace that absorbs the UDP-mode datagrams
so they are delivered rather than answered by ICMP port-unreachable. The traffic comes from a
reimplementation of the documented wire behaviour, **not** from the real LOIC tool.

**Why the real tool is not run.** LOIC is a Windows GUI application; its only unattended interface is
the HIVEMIND IRC C2 channel (a botnet-control mode that is out of scope, references/safety.md). There
is no safe, pinnable, headless way to drive the genuine binary here, and running an untrusted prebuilt
Windows binary would violate the lab's payload rules (Docker is not a VM boundary). So this lab
reimplements only LOIC's documented flood *wire behaviour* in clean-room Python, honestly marked as a
reimplementation. See references/lab-authoring.md → *Windows-only tool images (Wine/Mono)* for the
(currently unverified) reference path a future genuinely source-buildable Windows tool would use.

```mermaid
flowchart LR
  a["attacker (generator)<br/>198.51.100.3"]
  v["victim (nginx + udp sink)<br/>198.51.100.2"]
  a -- "tcp: connect flood, signature message" --> v
  a -- "udp: datagram flood, signature message" --> v
  a -- "http: GET flood, signature token" --> v
  v -- "HTTP 200 (tcp/http)" --> a
```

How it works: LOIC floods a target in one of three modes. In TCP and UDP mode it repeatedly sends its
configurable "TCP / UDP message" string; the public tool's signature marker is its own name,
**Low Orbit Ion Cannon**. In HTTP mode it sends a flood of HTTP GET requests. This lab carries that
same marker in every attack trace so a detector can tell LOIC-flavoured traffic from a generic flood.

What a detector keys on: the "Low Orbit Ion Cannon" signature string in TCP payloads and UDP datagrams,
the same marker as a query-string token on the HTTP GET flood, and the per-mode flood shape (many
short TCP connections, many UDP datagrams, or many HTTP GETs) from a single source.

How this lab produces it: `loic_reimpl.py` is a clean-room Python reimplementation. It sends only to
the victim inside the RFC 5737 TEST-NET subnet configured in `docker-compose.yml`, carries a fixed
detection-string marker (never a working weapon), and opens no connection to any address outside the
lab. The generator exits non-zero on an unknown mode and never falls back to another mode's traffic.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop many short connections
    A->>V: SYN -> connect to :80
    A->>V: "Low Orbit Ion Cannon" signature message
    V-->>A: close
  end
```

A TCP connect flood: the generator opens many short connections to the victim on port 80, sending the
LOIC signature message on each. The trace shows the SYN flood shape and the signature marker in the
TCP payloads.

### References

- [NewEraCracker/LOIC](https://github.com/NewEraCracker/LOIC) — a public mirror of the LOIC source documenting its TCP/UDP "message" field and HTTP flood modes; read as documentation of the wire behaviour, never built or executed here.
- [CWE-400: Uncontrolled Resource Consumption](https://cwe.mitre.org/data/definitions/400.html) — the weakness a flood exploits.
- [CAPEC-125: Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern.
- [MITRE ATT&CK T1499.002: Service Exhaustion Flood](https://attack.mitre.org/techniques/T1499/002/) — the TCP/HTTP flood technique.
- [MITRE ATT&CK T1498.001: Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the UDP flood technique.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80", "min": 100, "claim": "a TCP connect flood of at least 100 connections to the victim on port 80"},
  {"filter": "tcp.payload contains \"Low Orbit Ion Cannon\"", "min": 100, "claim": "each flood connection carries LOIC's signature message in its TCP payload (LOIC-distinct, not a generic flood)"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2", "distinct": "ip.src", "max": 1, "claim": "the flood comes from a single LOIC source"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated, no egress)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 960 frames (1..20000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2 && tcp.dstport==80' matches 120 frame(s), expected 100..∞ [claim: a TCP connect flood of at least 100 connections to the victim on port 80]
- PASS 'tcp.payload contains "Low Orbit Ion Cannon"' matches 120 frame(s), expected 100..∞ [claim: each flood connection carries LOIC's signature message in its TCP payload (LOIC-distinct, not a generic flood)]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2' matches 120 frame(s) with 1 distinct ip.src value(s), expected 0..1 [claim: the flood comes from a single LOIC source]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated, no egress)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode tcp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/tcp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/tcp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real multi-container topology with a real nginx victim is needed; the flood rate, the real server replies and the per-connection framing are what a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python flood client and one stdlib Python UDP sink on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- **Stand-ins:** 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- **Command:** `cyberlab run <lab> tcp`
- **Environment:** `MODE=tcp`, `PCAP=tcp`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/tcp.pcap tcp port 80 or udp port 80 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/loic_reimpl.py victim tcp` |
| sink | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/loic_reimpl.py --sink` (network of `service:victim`) |
| victim | `nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `(untagged)` | `sha256:f5ebb705d755` | `python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `f3f933fbf15ace76…` | same |
| [`loic_reimpl.py`](../loic_reimpl.py) | `44ec2df08bbc3990…` | same |
| [`nginx.conf`](../nginx.conf) | `22b2bc25e5ce81cc…` | same |

Generator output (last 1 lines of [`tcp.generator.log`](tcp.generator.log)):

```text
tcp: opened 120/120 connection(s) carrying the LOIC signature to victim:80
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> tcp` with the copy as `<lab-dir>`. It regenerates `out/tcp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
