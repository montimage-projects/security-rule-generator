# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:50:55Z; regenerate with: cyberlab doc <lab> benign.pcap -->

30+ ordinary lookups incl. 3 hex-hash lookups; rules 1091205/1091206 stay silent.

| | |
|---|---|
| Mission | dnscat2 DNS tunnel C2 in domain and direct modes (attack) vs ordinary DNS lookups (benign), for Snort 3 rules |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `1091205.sg2_dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:50:54Z |
| Frames | 60 (ether, pcap) |
| Duration | 6.480734 seconds (first packet 2026-12-05 20:50:43.246050 UTC) |
| Size | 7235 bytes |
| SHA-256 | `c4a855efb87ecdc6818a1e6197f03be5b4ae4289a5d57adc53d2abf01d6a9006` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.29.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) talks to **Server `172.29.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.29.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Server<br/>172.29.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "30 frames" --> n1
  n1 -- "30 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.29.0.2` | `de:4a:4c:5a:e2:be` | `generator` (`snortg2/kali-tools:20261205`) | 30 | 30 | Docker, while the lab ran |
| Server | `172.29.0.1` | `82:72:99:64:a5:90` | `victim` (`snortg2/kali-tools:20261205`) | 30 | 30 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1071.004 + dnscat2 README (github.com/iagox86/dnscat2: domain mode vs direct "dnscat." mode) → dnscat2 0.07 client --exec session to the Kali dnscat2 server

## What it contains

- **Protocol:** DNS over UDP 53
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** DNS tunnelling C2 with dnscat2 (T1071.004); dnscat2 0.07 server and C client
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, attack-direct.pcap, benign.pcap

### Exchange

30 of 60 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.29.0.2
  participant p1 as Server<br/>172.29.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x874f A www.google.com OPT
  p1-->>p0: [2] 0.000 s DNS Standard query response 0x874f A www.google.com A 192…
  p0->>p1: [3] 0.218 s DNS Standard query 0x2cc7 AAAA www.google.com OPT
  p1-->>p0: [4] 0.218 s DNS Standard query response 0x2cc7 Refused AAAA www.googl…
  p0->>p1: [5] 0.431 s DNS Standard query 0xbe19 A www.microsoft.com OPT
  p1-->>p0: [6] 0.431 s DNS Standard query response 0xbe19 A www.microsoft.com A …
  p0->>p1: [7] 0.647 s DNS Standard query 0x349b AAAA www.microsoft.com OPT
  p1-->>p0: [8] 0.647 s DNS Standard query response 0x349b Refused AAAA www.micro…
  p0->>p1: [9] 0.866 s DNS Standard query 0xc47b A update.microsoft.com OPT
  p1-->>p0: [10] 0.866 s DNS Standard query response 0xc47b A update.microsoft.co…
  p0->>p1: [11] 1.086 s DNS Standard query 0xb7ee AAAA update.microsoft.com OPT
  p1-->>p0: [12] 1.086 s DNS Standard query response 0xb7ee Refused AAAA update.m…
  p0->>p1: [13] 1.303 s DNS Standard query 0xd9e2 A login.live.com OPT
  p1-->>p0: [14] 1.303 s DNS Standard query response 0xd9e2 A login.live.com A 19…
  p0->>p1: [15] 1.519 s DNS Standard query 0x273c AAAA login.live.com OPT
  p1-->>p0: [16] 1.519 s DNS Standard query response 0x273c Refused AAAA login.li…
  p0->>p1: [17] 1.732 s DNS Standard query 0xf067 A www.amazon.com OPT
  p1-->>p0: [18] 1.732 s DNS Standard query response 0xf067 A www.amazon.com A 19…
  p0->>p1: [19] 2.009 s DNS Standard query 0x9201 AAAA www.amazon.com OPT
  p1-->>p0: [20] 2.009 s DNS Standard query response 0x9201 Refused AAAA www.amaz…
  p0->>p1: [21] 2.228 s DNS Standard query 0xfb06 A d2v9k5x3abc8.cloudfront.net …
  p1-->>p0: [22] 2.228 s DNS Standard query response 0xfb06 A d2v9k5x3abc8.cloudf…
  p0->>p1: [23] 2.444 s DNS Standard query 0x42f0 AAAA d2v9k5x3abc8.cloudfront.n…
  p1-->>p0: [24] 2.444 s DNS Standard query response 0x42f0 Refused AAAA d2v9k5x3…
  p0->>p1: [25] 2.658 s DNS Standard query 0xfa95 A e8218.dscb1.akamaiedge.net O…
  p1-->>p0: [26] 2.658 s DNS Standard query response 0xfa95 A e8218.dscb1.akamaie…
  p0->>p1: [27] 2.868 s DNS Standard query 0x1232 AAAA e8218.dscb1.akamaiedge.ne…
  p1-->>p0: [28] 2.868 s DNS Standard query response 0x1232 Refused AAAA e8218.ds…
  p0->>p1: [29] 3.082 s DNS Standard query 0xf261 A fp-afd-nocache.azureedge.net…
  p1-->>p0: [30] 3.082 s DNS Standard query response 0xf261 A fp-afd-nocache.azur…
  Note over p0,p1: 30 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [6, 4, 4, 4, 6, 4, 4, 6, 4, 6, 4, 4, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 60
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:60 bytes:6251
  ip                                     frames:60 bytes:6251
    udp                                  frames:60 bytes:6251
      dns                                frames:60 bytes:6251
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.29.0.2           <-> 172.29.0.1                30 3159 bytes      30 3092 bytes      60 6251 bytes     0.000000000         6.4807
```

Packets (first 40 of 60) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0x874f A www.google.com OPT
    2   0.000057   172.29.0.1 → 172.29.0.2   DNS 101 Standard query response 0x874f A www.google.com A 192.0.2.20 OPT
    3   0.217965   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0x2cc7 AAAA www.google.com OPT
    4   0.218052   172.29.0.1 → 172.29.0.2   DNS 91 Standard query response 0x2cc7 Refused AAAA www.google.com OPT
    5   0.430737   172.29.0.2 → 172.29.0.1   DNS 100 Standard query 0xbe19 A www.microsoft.com OPT
    6   0.430832   172.29.0.1 → 172.29.0.2   DNS 104 Standard query response 0xbe19 A www.microsoft.com A 192.0.2.20 OPT
    7   0.646908   172.29.0.2 → 172.29.0.1   DNS 100 Standard query 0x349b AAAA www.microsoft.com OPT
    8   0.646997   172.29.0.1 → 172.29.0.2   DNS 94 Standard query response 0x349b Refused AAAA www.microsoft.com OPT
    9   0.865890   172.29.0.2 → 172.29.0.1   DNS 103 Standard query 0xc47b A update.microsoft.com OPT
   10   0.865980   172.29.0.1 → 172.29.0.2   DNS 107 Standard query response 0xc47b A update.microsoft.com A 192.0.2.20 OPT
   11   1.085679   172.29.0.2 → 172.29.0.1   DNS 103 Standard query 0xb7ee AAAA update.microsoft.com OPT
   12   1.085775   172.29.0.1 → 172.29.0.2   DNS 97 Standard query response 0xb7ee Refused AAAA update.microsoft.com OPT
   13   1.302672   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0xd9e2 A login.live.com OPT
   14   1.302754   172.29.0.1 → 172.29.0.2   DNS 101 Standard query response 0xd9e2 A login.live.com A 192.0.2.20 OPT
   15   1.518878   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0x273c AAAA login.live.com OPT
   16   1.518970   172.29.0.1 → 172.29.0.2   DNS 91 Standard query response 0x273c Refused AAAA login.live.com OPT
   17   1.732333   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0xf067 A www.amazon.com OPT
   18   1.732418   172.29.0.1 → 172.29.0.2   DNS 101 Standard query response 0xf067 A www.amazon.com A 192.0.2.20 OPT
   19   2.009153   172.29.0.2 → 172.29.0.1   DNS 97 Standard query 0x9201 AAAA www.amazon.com OPT
   20   2.009246   172.29.0.1 → 172.29.0.2   DNS 91 Standard query response 0x9201 Refused AAAA www.amazon.com OPT
   21   2.228402   172.29.0.2 → 172.29.0.1   DNS 110 Standard query 0xfb06 A d2v9k5x3abc8.cloudfront.net OPT
   22   2.228478   172.29.0.1 → 172.29.0.2   DNS 114 Standard query response 0xfb06 A d2v9k5x3abc8.cloudfront.net A 192.0.2.20 OPT
   23   2.444202   172.29.0.2 → 172.29.0.1   DNS 110 Standard query 0x42f0 AAAA d2v9k5x3abc8.cloudfront.net OPT
   24   2.444289   172.29.0.1 → 172.29.0.2   DNS 104 Standard query response 0x42f0 Refused AAAA d2v9k5x3abc8.cloudfront.net OPT
   25   2.657788   172.29.0.2 → 172.29.0.1   DNS 109 Standard query 0xfa95 A e8218.dscb1.akamaiedge.net OPT
   26   2.657884   172.29.0.1 → 172.29.0.2   DNS 113 Standard query response 0xfa95 A e8218.dscb1.akamaiedge.net A 192.0.2.20 OPT
   27   2.867760   172.29.0.2 → 172.29.0.1   DNS 109 Standard query 0x1232 AAAA e8218.dscb1.akamaiedge.net OPT
   28   2.867839   172.29.0.1 → 172.29.0.2   DNS 103 Standard query response 0x1232 Refused AAAA e8218.dscb1.akamaiedge.net OPT
   29   3.081583   172.29.0.2 → 172.29.0.1   DNS 111 Standard query 0xf261 A fp-afd-nocache.azureedge.net OPT
   30   3.081680   172.29.0.1 → 172.29.0.2   DNS 115 Standard query response 0xf261 A fp-afd-nocache.azureedge.net A 192.0.2.20 OPT
   31   3.295175   172.29.0.2 → 172.29.0.1   DNS 111 Standard query 0x2340 AAAA fp-afd-nocache.azureedge.net OPT
   32   3.295251   172.29.0.1 → 172.29.0.2   DNS 105 Standard query response 0x2340 Refused AAAA fp-afd-nocache.azureedge.net OPT
   33   3.509583   172.29.0.2 → 172.29.0.1   DNS 100 Standard query 0xbf36 A ocsp.digicert.com OPT
   34   3.509681   172.29.0.1 → 172.29.0.2   DNS 104 Standard query response 0xbf36 A ocsp.digicert.com A 192.0.2.20 OPT
   35   3.724620   172.29.0.2 → 172.29.0.1   DNS 100 Standard query 0x458c AAAA ocsp.digicert.com OPT
   36   3.724698   172.29.0.1 → 172.29.0.2   DNS 94 Standard query response 0x458c Refused AAAA ocsp.digicert.com OPT
   37   3.935280   172.29.0.2 → 172.29.0.1   DNS 99 Standard query 0xf381 A time.windows.com OPT
   38   3.935350   172.29.0.1 → 172.29.0.2   DNS 103 Standard query response 0xf381 A time.windows.com A 192.0.2.20 OPT
   39   4.145549   172.29.0.2 → 172.29.0.1   DNS 99 Standard query 0x3388 AAAA time.windows.com OPT
   40   4.145631   172.29.0.1 → 172.29.0.2   DNS 93 Standard query response 0x3388 Refused AAAA time.windows.com OPT
… 20 more
```

</details>

## Mechanism: dnscat2 DNS tunnel (T1071.004)

**Who is who:** `generator` = dnscat2 C client 0.07 (the implant), `victim` = dnscat2 Ruby server 0.07 on UDP 53 (attack modes) or dnsmasq (benign). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant C as dnscat client
  participant S as dnscat2 server :53
  C->>S: query TXT/CNAME/MX <hex(dnscat packet)>.updates.example.net (or dnscat.<hex>)
  S-->>C: answer carrying <hex(dnscat packet)> in TXT/CNAME/MX data
  loop session (SYN, MSG polls/data, FIN)
    C->>S: next hex-encoded packet
    S-->>C: hex-encoded reply
  end
```

dnscat2 encodes each tunnel packet (packet id, type, session id, sequence numbers, data) as lowercase hex and splits it into DNS labels. In domain mode the labels sit under the attacker's domain; without a domain the client prefixes "dnscat." so the server recognises its traffic.

### In this trace

```mermaid
sequenceDiagram
  participant C as dig
  participant S as dnsmasq
  C->>S: A/AAAA/MX/TXT/SRV/PTR/CNAME lookups, 3 hash-style hex names
  S-->>C: answers
```

### References

- [MITRE ATT&CK T1071.004](https://attack.mitre.org/techniques/T1071/004/)
- [dnscat2 README and protocol docs](https://github.com/iagox86/dnscat2)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0", "min": 25, "claim": "ordinary lookups (A, AAAA, MX, TXT, SRV, PTR, CNAME)"},
  {"filter": "dns.flags.response == 1", "min": 25},
  {"filter": "dns.qry.name contains \"dnscat\"", "max": 0},
  {"filter": "dns", "min": 50, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 60 frames (1..50000)
- PASS 'dns.flags.response == 0' matches 30 frame(s), expected 25..∞ [claim: ordinary lookups (A, AAAA, MX, TXT, SRV, PTR, CNAME)]
- PASS 'dns.flags.response == 1' matches 30 frame(s), expected 25..∞
- PASS 'dns.qry.name contains "dnscat"' matches 0 frame(s), expected 0..0
- PASS 'dns' matches 60 frame(s), expected 50..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 53 or icmp` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim benign` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh benign` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `snortg2/kali-tools:20261205` | `sha256:1b3a473103e2` | — | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `cf034a620cba1736…` | same |
| [`gen.sh`](../gen.sh) | `5022ad9747ad565c…` | same |
| [`victim.sh`](../victim.sh) | `422b2a1ff20fda13…` | same |

Generator output (last 2 lines of [`benign.generator.log`](benign.generator.log)):

```text
victim=172.29.0.1 mode=benign
dig: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f.sha256.example-av.net' is not a legal name (label too long)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091205.sg2_dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
