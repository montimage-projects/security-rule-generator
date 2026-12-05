# udp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:59:55Z; regenerate with: cyberlab doc <lab> udp.pcap -->

Many UDP datagrams to the victim on port 80, each carrying the "Low Orbit Ion Cannon" signature payload, from one source.

| | |
|---|---|
| Mission | produce lab captures of LOIC's documented TCP/UDP/HTTP flood wire behaviour as a clean-room reimplementation, not the real tool |
| Standards | [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html), [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [T1498.001](https://attack.mitre.org/techniques/T1498/001/) |
| Lab | `loic_udp` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:59:54Z |
| Frames | 200 (ether, pcap) |
| Duration | 2.049294 seconds (first packet 2026-12-05 20:59:38.615818 UTC) |
| Size | 22024 bytes |
| SHA-256 | `c4c91c899bd7f4406955f07ced96242950c47bbcb760a72f065d42e63d6e6756` |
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
  n0 -- "200 frames" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.3` | `06:4d:99:bb:a7:a5` | `generator` (`python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`) | 200 | 0 | Docker, while the lab ran |
| Server | `198.51.100.2` | — | `victim` (`nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10`) | 0 | 200 | Docker, while the lab ran |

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

30 of 200 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.3
  participant p1 as Server<br/>198.51.100.2
  p0->>p1: [1] 0.000 s UDP 43417 → 80 Len=52
  p0->>p1: [2] 0.010 s UDP 43417 → 80 Len=52
  p0->>p1: [3] 0.021 s UDP 43417 → 80 Len=52
  p0->>p1: [4] 0.031 s UDP 43417 → 80 Len=52
  p0->>p1: [5] 0.041 s UDP 43417 → 80 Len=52
  p0->>p1: [6] 0.052 s UDP 43417 → 80 Len=52
  p0->>p1: [7] 0.062 s UDP 43417 → 80 Len=52
  p0->>p1: [8] 0.072 s UDP 43417 → 80 Len=52
  p0->>p1: [9] 0.083 s UDP 43417 → 80 Len=52
  p0->>p1: [10] 0.093 s UDP 43417 → 80 Len=52
  p0->>p1: [11] 0.103 s UDP 43417 → 80 Len=52
  p0->>p1: [12] 0.114 s UDP 43417 → 80 Len=52
  p0->>p1: [13] 0.124 s UDP 43417 → 80 Len=52
  p0->>p1: [14] 0.135 s UDP 43417 → 80 Len=52
  p0->>p1: [15] 0.145 s UDP 43417 → 80 Len=52
  p0->>p1: [16] 0.155 s UDP 43417 → 80 Len=52
  p0->>p1: [17] 0.166 s UDP 43417 → 80 Len=52
  p0->>p1: [18] 0.176 s UDP 43417 → 80 Len=52
  p0->>p1: [19] 0.186 s UDP 43417 → 80 Len=52
  p0->>p1: [20] 0.197 s UDP 43417 → 80 Len=52
  p0->>p1: [21] 0.207 s UDP 43417 → 80 Len=52
  p0->>p1: [22] 0.217 s UDP 43417 → 80 Len=52
  p0->>p1: [23] 0.227 s UDP 43417 → 80 Len=52
  p0->>p1: [24] 0.237 s UDP 43417 → 80 Len=52
  p0->>p1: [25] 0.248 s UDP 43417 → 80 Len=52
  p0->>p1: [26] 0.258 s UDP 43417 → 80 Len=52
  p0->>p1: [27] 0.268 s UDP 43417 → 80 Len=52
  p0->>p1: [28] 0.279 s UDP 43417 → 80 Len=52
  p0->>p1: [29] 0.289 s UDP 43417 → 80 Len=52
  p0->>p1: [30] 0.299 s UDP 43417 → 80 Len=52
  Note over p0,p1: 170 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2"]
  y-axis "frames"
  bar [10, 10, 10, 9, 10, 10, 9, 10, 10, 10, 9, 10, 10, 9, 10, 10, 10, 9, 10, 10, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "UDP" : 200
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:200 bytes:18800
  ip                                     frames:200 bytes:18800
    udp                                  frames:200 bytes:18800
      data                               frames:200 bytes:18800
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.3         <-> 198.51.100.2               0 0 bytes       200 18 kB         200 18 kB         0.000000000         2.0493
```

Packets (first 40 of 200) (`tshark -n -r udp.pcap`):

```text
    1   0.000000 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    2   0.010356 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    3   0.020732 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    4   0.031079 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    5   0.041415 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    6   0.051780 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    7   0.062045 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    8   0.072309 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
    9   0.082729 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   10   0.093060 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   11   0.103282 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   12   0.113691 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   13   0.124098 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   14   0.134523 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   15   0.144883 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   16   0.155424 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   17   0.165736 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   18   0.176107 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   19   0.186390 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   20   0.196639 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   21   0.206820 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   22   0.217000 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   23   0.227178 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   24   0.237424 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   25   0.247728 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   26   0.258024 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   27   0.268287 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   28   0.278635 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   29   0.289045 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   30   0.299414 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   31   0.309858 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   32   0.320276 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   33   0.330682 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   34   0.340996 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   35   0.351286 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   36   0.361518 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   37   0.371816 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   38   0.382066 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   39   0.392391 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
   40   0.402821 198.51.100.3 → 198.51.100.2 UDP 94 43417 → 80 Len=52
… 160 more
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
  participant S as Victim UDP sink (:80)
  loop many datagrams
    A->>S: UDP datagram "Low Orbit Ion Cannon"
  end
  Note over S: the sink absorbs them, so no ICMP port-unreachable
```

A UDP datagram flood: the generator sends many datagrams to the victim on UDP port 80, each carrying
the LOIC signature message. The UDP sink on the victim absorbs them, so the trace shows the datagram
flood and the signature marker without ICMP port-unreachable noise.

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
  {"filter": "udp.dstport==80 && ip.dst==198.51.100.2", "min": 150, "claim": "a UDP datagram flood of at least 150 datagrams to the victim on port 80"},
  {"filter": "udp.payload contains \"Low Orbit Ion Cannon\"", "min": 150, "claim": "each datagram carries LOIC's signature message (LOIC-distinct, not a generic flood)"},
  {"filter": "icmp.type==3", "max": 0, "claim": "the UDP sink absorbs the datagrams, so no ICMP port-unreachable is generated"},
  {"filter": "ip.src && !(ip.src==198.51.100.0/27)", "max": 0, "claim": "no source outside the lab /27 (isolated, no egress)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 200 frames (1..20000)
- PASS 'udp.dstport==80 && ip.dst==198.51.100.2' matches 200 frame(s), expected 150..∞ [claim: a UDP datagram flood of at least 150 datagrams to the victim on port 80]
- PASS 'udp.payload contains "Low Orbit Ion Cannon"' matches 200 frame(s), expected 150..∞ [claim: each datagram carries LOIC's signature message (LOIC-distinct, not a generic flood)]
- PASS 'icmp.type==3' matches 0 frame(s), expected 0..0 [claim: the UDP sink absorbs the datagrams, so no ICMP port-unreachable is generated]
- PASS 'ip.src && !(ip.src==198.51.100.0/27)' matches 0 frame(s), expected 0..0 [claim: no source outside the lab /27 (isolated, no egress)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode udp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/udp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
  s6["out/udp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — a real multi-container topology with a real nginx victim is needed; the flood rate, the real server replies and the per-connection framing are what a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim (pinned by @sha256 digest); one stdlib Python flood client and one stdlib Python UDP sink on python:3.12-slim (pinned by @sha256 digest). Every image is pinned by digest.
- **Stand-ins:** 198.51.100.2 is the victim, 198.51.100.3 the flood generator; no address outside TEST-NET-2 is used. CIC-IDS2018/US26 flood rates are DESIGN TARGETS only and are never tuned here; any US26 re-run is reported post-hoc.
- **Command:** `cyberlab run <lab> udp`
- **Environment:** `MODE=udp`, `PCAP=udp`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/udp.pcap tcp port 80 or udp port 80 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` | `python /lab/loic_reimpl.py victim udp` |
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

Generator output (last 1 lines of [`udp.generator.log`](udp.generator.log)):

```text
udp: sent 200/200 datagram(s) carrying the LOIC signature to victim:80
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`loic_udp`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> udp` with the copy as `<lab-dir>`. It regenerates `out/udp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
