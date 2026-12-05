# attack-domain.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:33Z; regenerate with: cyberlab doc <lab> attack-domain.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `g2suri-dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:04Z |
| Frames | 52 (ether, pcap) |
| Duration | 24.065923 seconds (first packet 2026-12-05 21:00:35.235189 UTC) |
| Size | 8566 bytes |
| SHA-256 | `485ad0eae8e759ff40147f879704aa477f0f9dbdd062c387e2f766d2ab83cd21` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, `g2suri/tools:2`) attacks **Victim `172.28.0.1`** (lab service `victim`, `g2suri/tools:2`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:2"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:2"]
  end
  n0 -- "26 frames" --> n1
  n1 -- "26 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `1e:28:f5:2f:fe:12` | `generator` (`g2suri/tools:2`) | 26 | 26 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `ea:12:2c:67:a8:20` | `victim` (`g2suri/tools:2`) | 26 | 26 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 52 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0xd48e MX 258303ac8c00000000348ba69aff…
  p1-->>p0: [2] 0.065 s DNS Standard query response 0xd48e MX 258303ac8c000000003…
  p0->>p1: [3] 1.018 s DNS Standard query 0x1b47 MX 23be00ac8c88269c166df0000092…
  p1-->>p0: [4] 1.018 s DNS Standard query response 0x1b47 MX 23be00ac8c88269c166…
  p0->>p1: [5] 1.018 s DNS Standard query 0x39b6 MX 214f01ac8c4af453dadfeb0001b3…
  p1-->>p0: [6] 1.019 s DNS Standard query response 0x39b6 MX 214f01ac8c4af453dad…
  p0->>p1: [7] 2.020 s DNS Standard query 0xfefc TXT 87fe01ac8ce38934173aa90002c…
  p1-->>p0: [8] 2.020 s DNS Standard query response 0xfefc TXT 87fe01ac8ce3893417…
  p0->>p1: [9] 3.022 s DNS Standard query 0x2db6 TXT 223601ac8c62824deb2ade00039…
  p1-->>p0: [10] 3.022 s DNS Standard query response 0x2db6 TXT 223601ac8c62824de…
  p0->>p1: [11] 4.024 s DNS Standard query 0xe063 MX 491501ac8c50ea562ed64700040…
  p1-->>p0: [12] 4.024 s DNS Standard query response 0xe063 MX 491501ac8c50ea562e…
  p0->>p1: [13] 5.026 s DNS Standard query 0x79e7 MX f19d01ac8c706f83d5bcd300053…
  p1-->>p0: [14] 5.026 s DNS Standard query response 0x79e7 MX f19d01ac8c706f83d5…
  p0->>p1: [15] 6.028 s DNS Standard query 0xfa48 MX ccc701ac8c2328282a020400061…
  p1-->>p0: [16] 6.028 s DNS Standard query response 0xfa48 MX ccc701ac8c2328282a…
  p0->>p1: [17] 7.030 s DNS Standard query 0x66c2 TXT e36101ac8c962b25ffd29d0007…
  p1-->>p0: [18] 7.030 s DNS Standard query response 0x66c2 TXT e36101ac8c962b25f…
  p0->>p1: [19] 8.032 s DNS Standard query 0xf7a4 CNAME fdd401ac8cc93fdea5d4e200…
  p1-->>p0: [20] 8.032 s DNS Standard query response 0xf7a4 CNAME fdd401ac8cc93fd…
  p0->>p1: [21] 9.034 s DNS Standard query 0xcc32 TXT 235901ac8c018f521d80330009…
  p1-->>p0: [22] 9.035 s DNS Standard query response 0xcc32 TXT 235901ac8c018f521…
  p0->>p1: [23] 10.036 s DNS Standard query 0xe779 CNAME c71601ac8c7baacf152ac40…
  p1-->>p0: [24] 10.037 s DNS Standard query response 0xe779 CNAME c71601ac8c7baa…
  p0->>p1: [25] 11.038 s DNS Standard query 0xb2d0 MX 483101ac8c81f7372cbb6a000b…
  p1-->>p0: [26] 11.039 s DNS Standard query response 0xb2d0 MX 483101ac8c81f7372…
  p0->>p1: [27] 12.040 s DNS Standard query 0xc540 TXT d33c01ac8c0122e2de476c000…
  p1-->>p0: [28] 12.041 s DNS Standard query response 0xc540 TXT d33c01ac8c0122e2…
  p0->>p1: [29] 13.042 s DNS Standard query 0x9206 TXT 7f5501ac8c674ba80eec0c000…
  p1-->>p0: [30] 13.042 s DNS Standard query response 0x9206 TXT 7f5501ac8c674ba8…
  Note over p0,p1: 22 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24"]
  y-axis "frames"
  bar [2, 4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 52
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:52 bytes:7710
  ip                                     frames:52 bytes:7710
    udp                                  frames:52 bytes:7710
      dns                                frames:52 bytes:7710
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                26 4689 bytes      26 3021 bytes      52 7710 bytes     0.000000000        24.0659
```

Packets (first 40 of 52) (`tshark -n -r attack-domain.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 224 Standard query 0xd48e MX 258303ac8c00000000348ba69aff1b150c073c7ef5e41b90565681161d39.c736f883066ad2a573ca6e35a65da6128020d5d7fc80e9acfe7ff268cda1. …
    2   0.064567   172.28.0.1 → 172.28.0.2   DNS 404 Standard query response 0xd48e MX 258303ac8c00000000348ba69aff1b150c073c7ef5e41b90565681161d39.c736f883066ad2a573ca6e35a65da6128020d5d7fc80e9acfe7f …
    3   1.017505   172.28.0.2 → 172.28.0.1   DNS 157 Standard query 0x1b47 MX 23be00ac8c88269c166df0000092f88cf249b7e05303768ae26bcf066a91.2dd6ad07a0b1950bade2.c2.example.test
    4   1.017939   172.28.0.1 → 172.28.0.2   DNS 223 Standard query response 0x1b47 MX 23be00ac8c88269c166df0000092f88cf249b7e05303768ae26bcf066a91.2dd6ad07a0b1950bade2.c2.example.test MX 10 d4c500ac8 …
    5   1.018030   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x39b6 MX 214f01ac8c4af453dadfeb0001b3ad39e5.c2.example.test
    6   1.018527   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0x39b6 MX 214f01ac8c4af453dadfeb0001b3ad39e5.c2.example.test MX 10 140001ac8c55f66bf08ad5ffff834241a5.c2.example.test
    7   2.020027   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xfefc TXT 87fe01ac8ce38934173aa90002c1f0d910.c2.example.test
    8   2.020407   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0xfefc TXT 87fe01ac8ce38934173aa90002c1f0d910.c2.example.test TXT
    9   3.021969   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x2db6 TXT 223601ac8c62824deb2ade00039e0b7fd6.c2.example.test
   10   3.022313   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0x2db6 TXT 223601ac8c62824deb2ade00039e0b7fd6.c2.example.test TXT
   11   4.023836   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xe063 MX 491501ac8c50ea562ed647000406227c23.c2.example.test
   12   4.024201   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0xe063 MX 491501ac8c50ea562ed647000406227c23.c2.example.test MX 10 531101ac8c17a4c0129fceffff834241a5.c2.example.test
   13   5.025877   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x79e7 MX f19d01ac8c706f83d5bcd30005384291cc.c2.example.test
   14   5.026261   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0x79e7 MX f19d01ac8c706f83d5bcd30005384291cc.c2.example.test MX 10 e16001ac8ce2e089654999ffff834241a5.c2.example.test
   15   6.027899   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xfa48 MX ccc701ac8c2328282a0204000610b4fc3d.c2.example.test
   16   6.028273   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0xfa48 MX ccc701ac8c2328282a0204000610b4fc3d.c2.example.test MX 10 104001ac8c1f9b56d85735ffff834241a5.c2.example.test
   17   7.029800   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x66c2 TXT e36101ac8c962b25ffd29d0007f6df5cff.c2.example.test
   18   7.030190   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0x66c2 TXT e36101ac8c962b25ffd29d0007f6df5cff.c2.example.test TXT
   19   8.031781   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xf7a4 CNAME fdd401ac8cc93fdea5d4e200082278e177.c2.example.test
   20   8.032334   172.28.0.1 → 172.28.0.2   DNS 174 Standard query response 0xf7a4 CNAME fdd401ac8cc93fdea5d4e200082278e177.c2.example.test CNAME 200b01ac8ca8d811388879ffff834241a5.c2.example.test
   21   9.034078   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xcc32 TXT 235901ac8c018f521d803300095e67649c.c2.example.test
   22   9.034543   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0xcc32 TXT 235901ac8c018f521d803300095e67649c.c2.example.test TXT
   23  10.036134   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xe779 CNAME c71601ac8c7baacf152ac4000a1c761d3d.c2.example.test
   24  10.036554   172.28.0.1 → 172.28.0.2   DNS 174 Standard query response 0xe779 CNAME c71601ac8c7baacf152ac4000a1c761d3d.c2.example.test CNAME 037c01ac8c70c94d4a050dffff834241a5.c2.example.test
   25  11.038152   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xb2d0 MX 483101ac8c81f7372cbb6a000b15166211.c2.example.test
   26  11.038579   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0xb2d0 MX 483101ac8c81f7372cbb6a000b15166211.c2.example.test MX 10 94c701ac8c5f916898251bffff834241a5.c2.example.test
   27  12.040178   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xc540 TXT d33c01ac8c0122e2de476c000cf4eb437b.c2.example.test
   28  12.040540   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0xc540 TXT d33c01ac8c0122e2de476c000cf4eb437b.c2.example.test TXT
   29  13.042074   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x9206 TXT 7f5501ac8c674ba80eec0c000d06e751a8.c2.example.test
   30  13.042470   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0x9206 TXT 7f5501ac8c674ba80eec0c000d06e751a8.c2.example.test TXT
   31  14.044097   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xd4f7 MX fc4a01ac8c4c0f5182de24000e931d4055.c2.example.test
   32  14.044573   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0xd4f7 MX fc4a01ac8c4c0f5182de24000e931d4055.c2.example.test MX 10 d7d901ac8c17c84b41dc38ffff834241a5.c2.example.test
   33  15.046051   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x5c02 TXT 999101ac8c9ffd3bd90572000ff7f298bf.c2.example.test
   34  15.046583   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0x5c02 TXT 999101ac8c9ffd3bd90572000ff7f298bf.c2.example.test TXT
   35  16.048232   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xfef9 MX 00ca01ac8c2a34e7b95aa7001080cd336a.c2.example.test
   36  16.048641   172.28.0.1 → 172.28.0.2   DNS 176 Standard query response 0xfef9 MX 00ca01ac8c2a34e7b95aa7001080cd336a.c2.example.test MX 10 391d01ac8c38dd5cd88dc1ffff834241a5.c2.example.test
   37  17.050059   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0xc191 TXT b0f801ac8c67c60a5efe080011e03989db.c2.example.test
   38  17.050461   172.28.0.1 → 172.28.0.2   DNS 157 Standard query response 0xc191 TXT b0f801ac8c67c60a5efe080011e03989db.c2.example.test TXT
   39  18.052929   172.28.0.2 → 172.28.0.1   DNS 110 Standard query 0x8ae5 CNAME 6a9f01ac8c5935af15b94300125f0a03c2.c2.example.test
   40  18.053330   172.28.0.1 → 172.28.0.2   DNS 174 Standard query response 0x8ae5 CNAME 6a9f01ac8c5935af15b94300125f0a03c2.c2.example.test CNAME 1b4801ac8cba9584ad57caffff834241a5.c2.example.test
… 12 more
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
  G->>V: attack-domain traffic
```

Real lab capture of mode attack-domain; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0 && dns.qry.name contains \".c2.example.test\"", "min": 20, "claim": "hex-encoded dnscat2 packets under the domain"},
  {"filter": "dns.flags.response == 1 && dns.count.answers > 0", "min": 10, "claim": "server answers (session established)"},
  {"filter": "dns.qry.name contains \"dnscat.\"", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 52 frames (1..10000)
- PASS 'dns.flags.response == 0 && dns.qry.name contains ".c2.example.test"' matches 26 frame(s), expected 20..∞ [claim: hex-encoded dnscat2 packets under the domain]
- PASS 'dns.flags.response == 1 && dns.count.answers > 0' matches 26 frame(s), expected 10..∞ [claim: server answers (session established)]
- PASS 'dns.qry.name contains "dnscat."' matches 0 frame(s), expected 0..0

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-domain"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-domain.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-domain.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack-domain`
- **Environment:** `MODE=attack-domain`, `PCAP=attack-domain`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-domain.pcap udp port 53` (network of `service:victim`) |
| generator | `g2suri/tools:2` | `bash /lab/gen.sh attack-domain` |
| victim | `g2suri/tools:2` | `bash /lab/victim.sh attack-domain` |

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

Generator output (last 2 lines of [`attack-domain.generator.log`](attack-domain.generator.log)):

```text
[[ WARNING ]] :: Starting: /bin/sh -c '/bin/sh'
[[ WARNING ]] :: Started: /bin/sh (pid: 13)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-domain` with the copy as `<lab-dir>`. It regenerates `out/attack-domain.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
