# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:33Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `g2suri-dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:02:18Z |
| Frames | 21 (ether, pcap) |
| Duration | 18.327308 seconds (first packet 2026-12-05 21:01:55.142321 UTC) |
| Size | 2588 bytes |
| SHA-256 | `df29665ed485788d7d29f56b3b8d262870b585b4a491acc71965a8f99227232d` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, `g2suri/tools:2`) talks to **Server `172.28.0.1`** (lab service `victim`, `g2suri/tools:2`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:2"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:2"]
  end
  n0 -- "20 frames" --> n1
  n1 -- "1 frame" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `6a:8f:27:d9:cd:ef` | `generator` (`g2suri/tools:2`) | 20 | 1 | Docker, while the lab ran |
| Server | `172.28.0.1` | `72:93:2b:91:f3:34` | `victim` (`g2suri/tools:2`) | 1 | 20 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack-domain.pcap: client with domain=c2.example.test, exec session, 25 s; attack-direct.pcap: no domain (dnscat. prefix), 25 s

## What it contains

- **Protocol:** see docker-compose capture filter (udp port 53)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack-domain.pcap, attack-direct.pcap, benign.pcap)

### Exchange

21 of 21 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x18b6 A www.example.test OPT
  p1-->>p0: [2] 0.000 s DNS Standard query response 0x18b6 No such name A www.exa…
  p0->>p1: [3] 0.021 s DNS Standard query 0xb194 TXT www.example.test OPT
  p0->>p1: [4] 1.037 s DNS Standard query 0xec82 MX www.example.test OPT
  p0->>p1: [5] 2.055 s DNS Standard query 0x7c4d CNAME www.example.test OPT
  p0->>p1: [6] 3.073 s DNS Standard query 0xca93 A mail.example.test OPT
  p0->>p1: [7] 4.090 s DNS Standard query 0x3d90 TXT mail.example.test OPT
  p0->>p1: [8] 5.106 s DNS Standard query 0x00f7 MX mail.example.test OPT
  p0->>p1: [9] 6.123 s DNS Standard query 0xb808 CNAME mail.example.test OPT
  p0->>p1: [10] 7.140 s DNS Standard query 0x793f A d3f1a9c0.cdn.example.test OPT
  p0->>p1: [11] 8.157 s DNS Standard query 0x82da TXT d3f1a9c0.cdn.example.test …
  p0->>p1: [12] 9.175 s DNS Standard query 0x2b14 MX d3f1a9c0.cdn.example.test O…
  p0->>p1: [13] 10.194 s DNS Standard query 0xee4b CNAME d3f1a9c0.cdn.example.te…
  p0->>p1: [14] 11.212 s DNS Standard query 0x4fbb A 5f2b9c1e7a3d4e6f.telemetry.…
  p0->>p1: [15] 12.231 s DNS Standard query 0x01d0 TXT 5f2b9c1e7a3d4e6f.telemetr…
  p0->>p1: [16] 13.248 s DNS Standard query 0x7a77 MX 5f2b9c1e7a3d4e6f.telemetry…
  p0->>p1: [17] 14.264 s DNS Standard query 0x1e4e CNAME 5f2b9c1e7a3d4e6f.teleme…
  p0->>p1: [18] 15.271 s DNS Standard query 0xe21c A _ldap._tcp.dc.example.test …
  p0->>p1: [19] 16.291 s DNS Standard query 0x57f2 TXT _ldap._tcp.dc.example.tes…
  p0->>p1: [20] 17.309 s DNS Standard query 0xa238 MX _ldap._tcp.dc.example.test…
  p0->>p1: [21] 18.327 s DNS Standard query 0xda28 CNAME _ldap._tcp.dc.example.t…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18"]
  y-axis "frames"
  bar [3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 21
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:21 bytes:2228
  ip                                     frames:21 bytes:2228
    udp                                  frames:21 bytes:2228
      dns                                frames:21 bytes:2228
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                 1 76 bytes       20 2152 bytes      21 2228 bytes     0.000000000        18.3273
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x18b6 A www.example.test OPT
    2   0.000322   172.28.0.1 → 172.28.0.2   DNS 76 Standard query response 0x18b6 No such name A www.example.test
    3   0.020591   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0xb194 TXT www.example.test OPT
    4   1.037478   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0xec82 MX www.example.test OPT
    5   2.055105   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x7c4d CNAME www.example.test OPT
    6   3.072774   172.28.0.2 → 172.28.0.1   DNS 100 Standard query 0xca93 A mail.example.test OPT
    7   4.090033   172.28.0.2 → 172.28.0.1   DNS 100 Standard query 0x3d90 TXT mail.example.test OPT
    8   5.106277   172.28.0.2 → 172.28.0.1   DNS 100 Standard query 0x00f7 MX mail.example.test OPT
    9   6.123445   172.28.0.2 → 172.28.0.1   DNS 100 Standard query 0xb808 CNAME mail.example.test OPT
   10   7.140386   172.28.0.2 → 172.28.0.1   DNS 108 Standard query 0x793f A d3f1a9c0.cdn.example.test OPT
   11   8.157390   172.28.0.2 → 172.28.0.1   DNS 108 Standard query 0x82da TXT d3f1a9c0.cdn.example.test OPT
   12   9.174508   172.28.0.2 → 172.28.0.1   DNS 108 Standard query 0x2b14 MX d3f1a9c0.cdn.example.test OPT
   13  10.194308   172.28.0.2 → 172.28.0.1   DNS 108 Standard query 0xee4b CNAME d3f1a9c0.cdn.example.test OPT
   14  11.211664   172.28.0.2 → 172.28.0.1   DNS 122 Standard query 0x4fbb A 5f2b9c1e7a3d4e6f.telemetry.example.test OPT
   15  12.230803   172.28.0.2 → 172.28.0.1   DNS 122 Standard query 0x01d0 TXT 5f2b9c1e7a3d4e6f.telemetry.example.test OPT
   16  13.248124   172.28.0.2 → 172.28.0.1   DNS 122 Standard query 0x7a77 MX 5f2b9c1e7a3d4e6f.telemetry.example.test OPT
   17  14.264364   172.28.0.2 → 172.28.0.1   DNS 122 Standard query 0x1e4e CNAME 5f2b9c1e7a3d4e6f.telemetry.example.test OPT
   18  15.271408   172.28.0.2 → 172.28.0.1   DNS 109 Standard query 0xe21c A _ldap._tcp.dc.example.test OPT
   19  16.290937   172.28.0.2 → 172.28.0.1   DNS 109 Standard query 0x57f2 TXT _ldap._tcp.dc.example.test OPT
   20  17.309057   172.28.0.2 → 172.28.0.1   DNS 109 Standard query 0xa238 MX _ldap._tcp.dc.example.test OPT
   21  18.327308   172.28.0.2 → 172.28.0.1   DNS 109 Standard query 0xda28 CNAME _ldap._tcp.dc.example.test OPT
```

</details>

## Mechanism: dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-domain.pcap, client with domain=c2.example.test, exec session, 25 s, attack-direct.pcap, no domain (dnscat. prefix), 25 s
  V-->>G: server replies
```

Attack traces: attack-domain.pcap: client with domain=c2.example.test, exec session, 25 s; attack-direct.pcap: no domain (dnscat. prefix), 25 s.
Benign traces: benign.pcap: dig A/TXT/MX/CNAME lookups including hex-looking CDN/telemetry names.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0", "min": 20},
  {"filter": "dns", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 21 frames (1..10000)
- PASS 'dns.flags.response == 0' matches 20 frame(s), expected 20..∞
- PASS 'dns' matches 21 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 53` (network of `service:victim`) |
| generator | `g2suri/tools:2` | `bash /lab/gen.sh benign` |
| victim | `g2suri/tools:2` | `bash /lab/victim.sh benign` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:2` | `sha256:db8b7e26ad19` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `89ed447b6b31cbeb…` | same |
| [`gen.sh`](../gen.sh) | `462eca9c227a0f8a…` | same |
| [`victim.sh`](../victim.sh) | `f6a9320a6ad1e256…` | same |

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
