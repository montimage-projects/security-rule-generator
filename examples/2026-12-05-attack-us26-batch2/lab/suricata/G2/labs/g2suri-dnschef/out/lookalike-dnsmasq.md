# lookalike-dnsmasq.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:36Z; regenerate with: cyberlab doc <lab> lookalike-dnsmasq.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) |
| Lab | `g2suri-dnschef` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:49:09Z |
| Frames | 12 (ether, pcap) |
| Duration | 1.063831 second (first packet 2026-12-05 20:49:03.321655 UTC) |
| Size | 1446 bytes |
| SHA-256 | `53c5a17d7a5e958f75c054cd380123039aa50a5880f95bc1040343c68e36a7da` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.27.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>g2suri/tools:1"]
  end
  n0 -- "6 frames" --> n1
  n1 -- "6 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `3a:a0:07:eb:68:bc` | `generator` (`g2suri/tools:1`) | 6 | 6 | Docker, while the lab ran |
| Server | `172.27.0.1` | `6a:0b:c0:fd:2d:fb` | `victim` (`g2suri/tools:1`) | 6 | 6 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) | Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack.pcap: dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries)

## What it contains

- **Protocol:** see docker-compose capture filter (udp port 53)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack.pcap, benign.pcap, lookalike-dnsmasq.pcap)

### Exchange

12 of 12 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0xd560 A bank.example.test OPT
  p1-->>p0: [2] 0.000 s DNS Standard query response 0xd560 A bank.example.test A …
  p0->>p1: [3] 0.015 s DNS Standard query 0x1e67 A login.example.test OPT
  p1-->>p0: [4] 0.016 s DNS Standard query response 0x1e67 A login.example.test A…
  p0->>p1: [5] 0.535 s DNS Standard query 0x02b3 A bank.example.test OPT
  p1-->>p0: [6] 0.535 s DNS Standard query response 0x02b3 A bank.example.test A …
  p0->>p1: [7] 0.539 s DNS Standard query 0x6503 A login.example.test OPT
  p1-->>p0: [8] 0.540 s DNS Standard query response 0x6503 A login.example.test A…
  p0->>p1: [9] 1.058 s DNS Standard query 0xf1ba A bank.example.test OPT
  p1-->>p0: [10] 1.058 s DNS Standard query response 0xf1ba A bank.example.test A…
  p0->>p1: [11] 1.064 s DNS Standard query 0xdf09 A login.example.test OPT
  p1-->>p0: [12] 1.064 s DNS Standard query response 0xdf09 A login.example.test …
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05"]
  y-axis "frames"
  bar [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:12 bytes:1230
  ip                                     frames:12 bytes:1230
    udp                                  frames:12 bytes:1230
      dns                                frames:12 bytes:1230
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                 6 627 bytes       6 603 bytes      12 1230 bytes     0.000000000         1.0638
```

Packets (`tshark -n -r lookalike-dnsmasq.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   DNS 100 Standard query 0xd560 A bank.example.test OPT
    2   0.000073   172.27.0.1 → 172.27.0.2   DNS 104 Standard query response 0xd560 A bank.example.test A 192.0.2.66 OPT
    3   0.015493   172.27.0.2 → 172.27.0.1   DNS 101 Standard query 0x1e67 A login.example.test OPT
    4   0.015573   172.27.0.1 → 172.27.0.2   DNS 105 Standard query response 0x1e67 A login.example.test A 192.0.2.67 OPT
    5   0.534687   172.27.0.2 → 172.27.0.1   DNS 100 Standard query 0x02b3 A bank.example.test OPT
    6   0.534754   172.27.0.1 → 172.27.0.2   DNS 104 Standard query response 0x02b3 A bank.example.test A 192.0.2.66 OPT
    7   0.539412   172.27.0.2 → 172.27.0.1   DNS 101 Standard query 0x6503 A login.example.test OPT
    8   0.539550   172.27.0.1 → 172.27.0.2   DNS 105 Standard query response 0x6503 A login.example.test A 192.0.2.67 OPT
    9   1.058327   172.27.0.2 → 172.27.0.1   DNS 100 Standard query 0xf1ba A bank.example.test OPT
   10   1.058421   172.27.0.1 → 172.27.0.2   DNS 104 Standard query response 0xf1ba A bank.example.test A 192.0.2.66 OPT
   11   1.063652   172.27.0.2 → 172.27.0.1   DNS 101 Standard query 0xdf09 A login.example.test OPT
   12   1.063831   172.27.0.1 → 172.27.0.2   DNS 105 Standard query response 0xdf09 A login.example.test A 192.0.2.67 OPT
```

</details>

## Mechanism: dnschef 0.4 (a395411) answers spoofed A records vs an unbound resolver; dnsmasq local answers as look-alike

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries)
  V-->>G: server replies
```

Attack traces: attack.pcap: dig A bank/login.example.test at dnschef --fakeip 192.0.2.66 (6 queries).
Benign traces: benign.pcap: the same queries answered by unbound local-data (TTL 3600/300); lookalike-dnsmasq.pcap: dnsmasq --address answers (look-alike, reported only).
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: lookalike-dnsmasq traffic
```

Real lab capture of mode lookalike-dnsmasq; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1565.002 Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 1 && dns.a == 192.0.2.66", "min": 3}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 12 frames (1..10000)
- PASS 'dns.flags.response == 1 && dns.a == 192.0.2.66' matches 3 frame(s), expected 3..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode lookalike-dnsmasq"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/lookalike-dnsmasq.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 3 checks, PASS"]
  s6["out/lookalike-dnsmasq.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> lookalike-dnsmasq`
- **Environment:** `MODE=lookalike-dnsmasq`, `PCAP=lookalike-dnsmasq`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/lookalike-dnsmasq.pcap udp port 53` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh lookalike-dnsmasq` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh lookalike-dnsmasq` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:1` | `sha256:7965b7b966f0` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `56b40d74dcd2a492…` | same |
| [`gen.sh`](../gen.sh) | `29882fc1280ba97b…` | same |
| [`victim.sh`](../victim.sh) | `04fc85c3ba4b8f1c…` | same |

Generator output (last 15 lines of [`lookalike-dnsmasq.generator.log`](lookalike-dnsmasq.generator.log)):

```text
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
;; QUESTION SECTION:
;login.example.test.		IN	A

;; ANSWER SECTION:
login.example.test.	0	IN	A	192.0.2.67

;; Query time: 1 msec
;; SERVER: 172.27.0.1#53(172.27.0.1) (UDP)
;; WHEN: Sat Dec 05 20:49:04 UTC 2026
;; MSG SIZE  rcvd: 63
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dnschef`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> lookalike-dnsmasq` with the copy as `<lab-dir>`. It regenerates `out/lookalike-dnsmasq.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
