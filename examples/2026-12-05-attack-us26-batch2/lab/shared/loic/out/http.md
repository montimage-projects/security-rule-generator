# http.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T23:11:32Z; regenerate with: cyberlab doc <lab> http.pcap -->

Many HTTP GET requests to the victim carrying the "Low_Orbit_Ion_Cannon" signature token in the query string, answered with HTTP 200.

| | |
|---|---|
| Mission | produce lab captures of LOIC's documented TCP/UDP/HTTP flood wire behaviour as a clean-room reimplementation, not the real tool |
| Standards | [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1498.001](https://attack.mitre.org/techniques/T1498/001/) |
| Lab | `loic` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:11:31Z |
| Frames | 1200 (ether, pcap) |
| Duration | 3.665747 seconds (first packet 2026-12-05 23:11:13.600964 UTC) |
| Size | 131914 bytes |
| SHA-256 | `bece6d2fc2125e9a0a60aca5a6c0b577b2f4ba157a40dc24170f5a296ff2cd02` |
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
  n1 -- "600 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `d2:4d:20:9a:b7:d5` | `generator` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 600 | 600 | Docker, while the lab ran |
| Server | `198.51.100.2` | `06:57:d6:48:dc:7f` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 600 | 600 | Docker, while the lab ran |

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

30 of 1200 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 51136 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=0 HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 0.031 s TCP 51148 → 80 [SYN]
  p0->>p1: [14] 0.031 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=1 HTTP/1.1
  p1-->>p0: [16] 0.031 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.062 s TCP 51156 → 80 [SYN]
  p0->>p1: [24] 0.062 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=2 HTTP/1.1
  p1-->>p0: [26] 0.062 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 0.093 s TCP 51170 → 80 [SYN]
  p0->>p1: [34] 0.093 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=3 HTTP/1.1
  p1-->>p0: [36] 0.093 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 0.124 s TCP 51186 → 80 [SYN]
  p0->>p1: [44] 0.124 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=4 HTTP/1.1
  p1-->>p0: [46] 0.124 s HTTP HTTP/1.1 200 OK
  p0->>p1: [51] 0.155 s TCP 51188 → 80 [SYN]
  p0->>p1: [54] 0.155 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=5 HTTP/1.1
  p1-->>p0: [56] 0.155 s HTTP HTTP/1.1 200 OK
  p0->>p1: [61] 0.186 s TCP 51198 → 80 [SYN]
  p0->>p1: [64] 0.186 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=6 HTTP/1.1
  p1-->>p0: [66] 0.186 s HTTP HTTP/1.1 200 OK
  p0->>p1: [71] 0.216 s TCP 51208 → 80 [SYN]
  p0->>p1: [74] 0.216 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=7 HTTP/1.1
  p1-->>p0: [76] 0.216 s HTTP HTTP/1.1 200 OK
  p0->>p1: [81] 0.247 s TCP 51220 → 80 [SYN]
  p0->>p1: [84] 0.247 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=8 HTTP/1.1
  p1-->>p0: [86] 0.247 s HTTP HTTP/1.1 200 OK
  p0->>p1: [91] 0.278 s TCP 51234 → 80 [SYN]
  p0->>p1: [94] 0.279 s HTTP GET /?id=Low_Orbit_Ion_Cannon#amp;seq=9 HTTP/1.1
  p1-->>p0: [96] 0.279 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 1170 more frame(s) not drawn, 840 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6"]
  y-axis "frames"
  bar [70, 60, 70, 60, 70, 60, 70, 60, 70, 60, 70, 60, 70, 60, 70, 60, 70, 60, 30]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 960
  "HTTP" : 240
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1200 bytes:112690
  ip                                     frames:1200 bytes:112690
    tcp                                  frames:1200 bytes:112690
      http                               frames:240 bytes:47410
        data                             frames:120 bytes:27000
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2             600 59 kB         600 53 kB        1200 112 kB        0.000000000         3.6657
```

Packets (first 40 of 1200) (`tshark -n -r http.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 51136 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852809486 TSecr=0 WS=1024
    2   0.000024 198.51.100.2 → 198.51.100.3 TCP 74 80 → 51136 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638759748 TSecr=3852809486 WS=1024
    3   0.000040 198.51.100.3 → 198.51.100.2 TCP 66 51136 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852809486 TSecr=3638759748
    4   0.000081 198.51.100.3 → 198.51.100.2 HTTP 169 GET /?id=Low_Orbit_Ion_Cannon&seq=0 HTTP/1.1 
    5   0.000087 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51136 [ACK] Seq=1 Ack=104 Win=65536 Len=0 TSval=3638759748 TSecr=3852809486
    6   0.000292 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
    7   0.000326 198.51.100.3 → 198.51.100.2 TCP 66 51136 → 80 [ACK] Seq=104 Ack=160 Win=64512 Len=0 TSval=3852809486 TSecr=3638759748
    8   0.000365 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51136 [FIN, ACK] Seq=160 Ack=104 Win=65536 Len=0 TSval=3638759748 TSecr=3852809486
    9   0.000388 198.51.100.3 → 198.51.100.2 TCP 66 51136 → 80 [FIN, ACK] Seq=104 Ack=161 Win=64512 Len=0 TSval=3852809486 TSecr=3638759748
   10   0.000396 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51136 [ACK] Seq=161 Ack=105 Win=65536 Len=0 TSval=3638759748 TSecr=3852809486
   11   0.030949 198.51.100.3 → 198.51.100.2 TCP 74 51148 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852809517 TSecr=0 WS=1024
   12   0.030972 198.51.100.2 → 198.51.100.3 TCP 74 80 → 51148 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638759779 TSecr=3852809517 WS=1024
   13   0.030986 198.51.100.3 → 198.51.100.2 TCP 66 51148 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852809517 TSecr=3638759779
   14   0.031018 198.51.100.3 → 198.51.100.2 HTTP 169 GET /?id=Low_Orbit_Ion_Cannon&seq=1 HTTP/1.1 
   15   0.031024 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51148 [ACK] Seq=1 Ack=104 Win=65536 Len=0 TSval=3638759779 TSecr=3852809517
   16   0.031227 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   17   0.031258 198.51.100.3 → 198.51.100.2 TCP 66 51148 → 80 [ACK] Seq=104 Ack=160 Win=64512 Len=0 TSval=3852809517 TSecr=3638759779
   18   0.031290 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51148 [FIN, ACK] Seq=160 Ack=104 Win=65536 Len=0 TSval=3638759779 TSecr=3852809517
   19   0.031312 198.51.100.3 → 198.51.100.2 TCP 66 51148 → 80 [FIN, ACK] Seq=104 Ack=161 Win=64512 Len=0 TSval=3852809517 TSecr=3638759779
   20   0.031319 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51148 [ACK] Seq=161 Ack=105 Win=65536 Len=0 TSval=3638759779 TSecr=3852809517
   21   0.061850 198.51.100.3 → 198.51.100.2 TCP 74 51156 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852809548 TSecr=0 WS=1024
   22   0.061871 198.51.100.2 → 198.51.100.3 TCP 74 80 → 51156 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638759810 TSecr=3852809548 WS=1024
   23   0.061884 198.51.100.3 → 198.51.100.2 TCP 66 51156 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852809548 TSecr=3638759810
   24   0.061914 198.51.100.3 → 198.51.100.2 HTTP 169 GET /?id=Low_Orbit_Ion_Cannon&seq=2 HTTP/1.1 
   25   0.061920 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51156 [ACK] Seq=1 Ack=104 Win=65536 Len=0 TSval=3638759810 TSecr=3852809548
   26   0.062104 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   27   0.062139 198.51.100.3 → 198.51.100.2 TCP 66 51156 → 80 [ACK] Seq=104 Ack=160 Win=64512 Len=0 TSval=3852809548 TSecr=3638759810
   28   0.062170 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51156 [FIN, ACK] Seq=160 Ack=104 Win=65536 Len=0 TSval=3638759810 TSecr=3852809548
   29   0.062191 198.51.100.3 → 198.51.100.2 TCP 66 51156 → 80 [FIN, ACK] Seq=104 Ack=161 Win=64512 Len=0 TSval=3852809548 TSecr=3638759810
   30   0.062198 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51156 [ACK] Seq=161 Ack=105 Win=65536 Len=0 TSval=3638759810 TSecr=3852809548
   31   0.092923 198.51.100.3 → 198.51.100.2 TCP 74 51170 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3852809579 TSecr=0 WS=1024
   32   0.092951 198.51.100.2 → 198.51.100.3 TCP 74 80 → 51170 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3638759841 TSecr=3852809579 WS=1024
   33   0.092970 198.51.100.3 → 198.51.100.2 TCP 66 51170 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3852809579 TSecr=3638759841
   34   0.093006 198.51.100.3 → 198.51.100.2 HTTP 169 GET /?id=Low_Orbit_Ion_Cannon&seq=3 HTTP/1.1 
   35   0.093011 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51170 [ACK] Seq=1 Ack=104 Win=65536 Len=0 TSval=3638759841 TSecr=3852809579
   36   0.093175 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   37   0.093193 198.51.100.3 → 198.51.100.2 TCP 66 51170 → 80 [ACK] Seq=104 Ack=160 Win=64512 Len=0 TSval=3852809579 TSecr=3638759841
   38   0.093215 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51170 [FIN, ACK] Seq=160 Ack=104 Win=65536 Len=0 TSval=3638759841 TSecr=3852809579
   39   0.093231 198.51.100.3 → 198.51.100.2 TCP 66 51170 → 80 [FIN, ACK] Seq=104 Ack=161 Win=64512 Len=0 TSval=3852809579 TSecr=3638759841
   40   0.093237 198.51.100.2 → 198.51.100.3 TCP 66 80 → 51170 [ACK] Seq=161 Ack=105 Win=65536 Len=0 TSval=3638759841 TSecr=3852809579
… 1160 more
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
  loop many GETs
    A->>V: GET /?id=Low_Orbit_Ion_Cannon
    V-->>A: HTTP 200
  end
```

An HTTP GET flood: the generator sends many GET requests carrying the "Low_Orbit_Ion_Cannon" signature
token in the query string, each answered by nginx with HTTP 200.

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
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 100, "claim": "an HTTP GET flood of at least 100 requests to the victim"},
  {"filter": "http.request.uri contains \"Low_Orbit_Ion_Cannon\"", "min": 100, "claim": "each GET carries LOIC's signature token in the query string (LOIC-distinct)"},
  {"filter": "http.response.code==200 && ip.src==198.51.100.2", "min": 100, "claim": "the victim nginx answers the flood with HTTP 200"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated, no egress)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1200 frames (1..20000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 120 frame(s), expected 100..∞ [claim: an HTTP GET flood of at least 100 requests to the victim]
- PASS 'http.request.uri contains "Low_Orbit_Ion_Cannon"' matches 120 frame(s), expected 100..∞ [claim: each GET carries LOIC's signature token in the query string (LOIC-distinct)]
- PASS 'http.response.code==200 && ip.src==198.51.100.2' matches 120 frame(s), expected 100..∞ [claim: the victim nginx answers the flood with HTTP 200]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated, no egress)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode http"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/http.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/http.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real multi-container topology with a real nginx victim is needed; the flood rate, the real server replies and the per-connection framing are what a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python flood client and one stdlib Python UDP sink on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- **Stand-ins:** 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- **Command:** `cyberlab run <lab> http`
- **Environment:** `MODE=http`, `PCAP=http`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/http.pcap tcp port 80 or udp port 80 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/loic_reimpl.py victim http` |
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

Generator output (last 1 lines of [`http.generator.log`](http.generator.log)):

```text
http: sent 120/120 GET(s) carrying the LOIC signature token to victim:80
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`loic`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> http` with the copy as `<lab-dir>`. It regenerates `out/http.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
