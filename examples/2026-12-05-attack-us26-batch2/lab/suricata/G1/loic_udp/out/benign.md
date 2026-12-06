# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:00:21Z; regenerate with: cyberlab doc <lab> benign.pcap -->

A few ordinary paced HTTP GETs to the same victim, no signature, no flood.

| | |
|---|---|
| Mission | produce lab captures of LOIC's documented TCP/UDP/HTTP flood wire behaviour as a clean-room reimplementation, not the real tool |
| Standards | [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1498.001](https://attack.mitre.org/techniques/T1498/001/) |
| Lab | `loic_udp` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:00:20Z |
| Frames | 50 (ether, pcap) |
| Duration | 4.004486 seconds (first packet 2026-12-05 21:00:01.083430 UTC) |
| Size | 5364 bytes |
| SHA-256 | `dacc4f6c6452126d06f6d7e70bc16da9d0c9049dd18bf6b35990a29a84d7d9ff` |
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
  n0 -- "25 frames" --> n1
  n1 -- "25 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `da:b0:1c:4f:ae:01` | `generator` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 25 | 25 | Docker, while the lab ran |
| Server | `198.51.100.2` | `aa:ec:86:db:cb:76` | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 25 | 25 | Docker, while the lab ran |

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

15 of 50 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s TCP 39954 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [11] 1.001 s TCP 50626 → 80 [SYN]
  p0->>p1: [14] 1.001 s HTTP GET / HTTP/1.1
  p1-->>p0: [16] 1.001 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 2.001 s TCP 50638 → 80 [SYN]
  p0->>p1: [24] 2.002 s HTTP GET / HTTP/1.1
  p1-->>p0: [26] 2.002 s HTTP HTTP/1.1 200 OK
  p0->>p1: [31] 3.002 s TCP 50646 → 80 [SYN]
  p0->>p1: [34] 3.002 s HTTP GET / HTTP/1.1
  p1-->>p0: [36] 3.002 s HTTP HTTP/1.1 200 OK
  p0->>p1: [41] 4.004 s TCP 50648 → 80 [SYN]
  p0->>p1: [44] 4.004 s HTTP GET / HTTP/1.1
  p1-->>p0: [46] 4.004 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 35 more frame(s) not drawn, 35 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4"]
  y-axis "frames"
  bar [10, 0, 0, 0, 0, 10, 0, 0, 0, 0, 10, 0, 0, 0, 0, 10, 0, 0, 0, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 40
  "HTTP" : 10
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:50 bytes:4540
  ip                                     frames:50 bytes:4540
    tcp                                  frames:50 bytes:4540
      http                               frames:10 bytes:1820
        data                             frames:5 bytes:1125
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2              25 2485 bytes      25 2055 bytes      50 4540 bytes     0.000000000         4.0045
```

Packets (first 40 of 50) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 TCP 74 39954 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844936968 TSecr=0 WS=1024
    2   0.000026 198.51.100.2 → 198.51.100.3 TCP 74 80 → 39954 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630887230 TSecr=3844936968 WS=1024
    3   0.000044 198.51.100.3 → 198.51.100.2 TCP 66 39954 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844936968 TSecr=3630887230
    4   0.000088 198.51.100.3 → 198.51.100.2 HTTP 139 GET / HTTP/1.1 
    5   0.000093 198.51.100.2 → 198.51.100.3 TCP 66 80 → 39954 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=3630887230 TSecr=3844936968
    6   0.000190 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
    7   0.000216 198.51.100.3 → 198.51.100.2 TCP 66 39954 → 80 [ACK] Seq=74 Ack=160 Win=64512 Len=0 TSval=3844936969 TSecr=3630887231
    8   0.000239 198.51.100.2 → 198.51.100.3 TCP 66 80 → 39954 [FIN, ACK] Seq=160 Ack=74 Win=65536 Len=0 TSval=3630887231 TSecr=3844936969
    9   0.000266 198.51.100.3 → 198.51.100.2 TCP 66 39954 → 80 [FIN, ACK] Seq=74 Ack=161 Win=64512 Len=0 TSval=3844936969 TSecr=3630887231
   10   0.000277 198.51.100.2 → 198.51.100.3 TCP 66 80 → 39954 [ACK] Seq=161 Ack=75 Win=65536 Len=0 TSval=3630887231 TSecr=3844936969
   11   1.000741 198.51.100.3 → 198.51.100.2 TCP 74 50626 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844937969 TSecr=0 WS=1024
   12   1.000759 198.51.100.2 → 198.51.100.3 TCP 74 80 → 50626 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630888231 TSecr=3844937969 WS=1024
   13   1.000770 198.51.100.3 → 198.51.100.2 TCP 66 50626 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844937969 TSecr=3630888231
   14   1.000794 198.51.100.3 → 198.51.100.2 HTTP 139 GET / HTTP/1.1 
   15   1.000797 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50626 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=3630888231 TSecr=3844937969
   16   1.000901 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   17   1.000917 198.51.100.3 → 198.51.100.2 TCP 66 50626 → 80 [ACK] Seq=74 Ack=160 Win=64512 Len=0 TSval=3844937969 TSecr=3630888231
   18   1.000941 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50626 [FIN, ACK] Seq=160 Ack=74 Win=65536 Len=0 TSval=3630888231 TSecr=3844937969
   19   1.000953 198.51.100.3 → 198.51.100.2 TCP 66 50626 → 80 [FIN, ACK] Seq=74 Ack=161 Win=64512 Len=0 TSval=3844937969 TSecr=3630888231
   20   1.000957 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50626 [ACK] Seq=161 Ack=75 Win=65536 Len=0 TSval=3630888231 TSecr=3844937969
   21   2.001454 198.51.100.3 → 198.51.100.2 TCP 74 50638 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844938970 TSecr=0 WS=1024
   22   2.001470 198.51.100.2 → 198.51.100.3 TCP 74 80 → 50638 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630889232 TSecr=3844938970 WS=1024
   23   2.001481 198.51.100.3 → 198.51.100.2 TCP 66 50638 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844938970 TSecr=3630889232
   24   2.001506 198.51.100.3 → 198.51.100.2 HTTP 139 GET / HTTP/1.1 
   25   2.001509 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50638 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=3630889232 TSecr=3844938970
   26   2.001606 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   27   2.001625 198.51.100.3 → 198.51.100.2 TCP 66 50638 → 80 [ACK] Seq=74 Ack=160 Win=64512 Len=0 TSval=3844938970 TSecr=3630889232
   28   2.001647 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50638 [FIN, ACK] Seq=160 Ack=74 Win=65536 Len=0 TSval=3630889232 TSecr=3844938970
   29   2.001659 198.51.100.3 → 198.51.100.2 TCP 66 50638 → 80 [FIN, ACK] Seq=74 Ack=161 Win=64512 Len=0 TSval=3844938970 TSecr=3630889232
   30   2.001662 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50638 [ACK] Seq=161 Ack=75 Win=65536 Len=0 TSval=3630889232 TSecr=3844938970
   31   3.002143 198.51.100.3 → 198.51.100.2 TCP 74 50646 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3844939971 TSecr=0 WS=1024
   32   3.002161 198.51.100.2 → 198.51.100.3 TCP 74 80 → 50646 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3630890233 TSecr=3844939971 WS=1024
   33   3.002172 198.51.100.3 → 198.51.100.2 TCP 66 50646 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3844939971 TSecr=3630890233
   34   3.002193 198.51.100.3 → 198.51.100.2 HTTP 139 GET / HTTP/1.1 
   35   3.002196 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50646 [ACK] Seq=1 Ack=74 Win=65536 Len=0 TSval=3630890233 TSecr=3844939971
   36   3.002291 198.51.100.2 → 198.51.100.3 HTTP 225 HTTP/1.1 200 OK 
   37   3.002317 198.51.100.3 → 198.51.100.2 TCP 66 50646 → 80 [ACK] Seq=74 Ack=160 Win=64512 Len=0 TSval=3844939971 TSecr=3630890233
   38   3.002340 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50646 [FIN, ACK] Seq=160 Ack=74 Win=65536 Len=0 TSval=3630890233 TSecr=3844939971
   39   3.002359 198.51.100.3 → 198.51.100.2 TCP 66 50646 → 80 [FIN, ACK] Seq=74 Ack=161 Win=64512 Len=0 TSval=3844939971 TSecr=3630890233
   40   3.002366 198.51.100.2 → 198.51.100.3 TCP 66 80 → 50646 [ACK] Seq=161 Ack=75 Win=65536 Len=0 TSval=3630890233 TSecr=3844939971
… 10 more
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
  participant C as Client (generator)
  participant V as Server (nginx)
  loop a few paced requests
    C->>V: GET /
    V-->>C: HTTP 200
  end
```

A few ordinary paced HTTP GETs to the same victim, with no signature marker and no flood rate, for
contrast.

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
  {"filter": "http.request && ip.dst==198.51.100.2", "min": 1, "claim": "the benign client sends a few ordinary HTTP GETs"},
  {"filter": "http.request.uri contains \"Low_Orbit_Ion_Cannon\"", "max": 0, "claim": "no LOIC signature token in benign traffic"},
  {"filter": "tcp.payload contains \"Low Orbit Ion Cannon\"", "max": 0, "claim": "no LOIC signature message in benign traffic"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2", "max": 15, "claim": "benign stays well below the flood connection count"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 50 frames (1..20000)
- PASS 'http.request && ip.dst==198.51.100.2' matches 5 frame(s), expected 1..∞ [claim: the benign client sends a few ordinary HTTP GETs]
- PASS 'http.request.uri contains "Low_Orbit_Ion_Cannon"' matches 0 frame(s), expected 0..0 [claim: no LOIC signature token in benign traffic]
- PASS 'tcp.payload contains "Low Orbit Ion Cannon"' matches 0 frame(s), expected 0..0 [claim: no LOIC signature message in benign traffic]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.dst==198.51.100.2' matches 5 frame(s), expected 0..15 [claim: benign stays well below the flood connection count]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27]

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

- **Generator:** lab — a real multi-container topology with a real nginx victim is needed; the flood rate, the real server replies and the per-connection framing are what a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python flood client and one stdlib Python UDP sink on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- **Stand-ins:** 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 80 or udp port 80 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/loic_reimpl.py victim benign` |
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
| [`docker-compose.yml`](../docker-compose.yml) | `a38f3c008f0f5317…` | same |
| [`loic_reimpl.py`](../loic_reimpl.py) | `44ec2df08bbc3990…` | same |
| [`nginx.conf`](../nginx.conf) | `22b2bc25e5ce81cc…` | same |

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
benign: sent 5/5 ordinary GET(s) to victim:80
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`loic_udp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
