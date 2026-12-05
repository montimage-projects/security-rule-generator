# attack-direct.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:33Z; regenerate with: cyberlab doc <lab> attack-direct.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | dnscat2 (iagox86, 42f8d78) C client to Ruby server over DNS, domain and direct modes, vs normal lookups, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `g2suri-dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:44Z |
| Frames | 52 (ether, pcap) |
| Duration | 24.068196 seconds (first packet 2026-12-05 21:01:14.871863 UTC) |
| Size | 7946 bytes |
| SHA-256 | `ac0776e71596bd14e42a38dcb871b1a84b1403423e883f21cba0461a30f49b8a` |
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
| Attacker | `172.28.0.2` | `16:82:cb:c2:37:0d` | `generator` (`g2suri/tools:2`) | 26 | 26 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `02:b5:5c:03:2b:b5` | `victim` (`g2suri/tools:2`) | 26 | 26 | Docker, while the lab ran |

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
  p0->>p1: [1] 0.000 s DNS Standard query 0x601f CNAME dnscat.c1960383f100000000…
  p1-->>p0: [2] 0.066 s DNS Standard query response 0x601f CNAME dnscat.c1960383f…
  p0->>p1: [3] 1.020 s DNS Standard query 0x1623 CNAME dnscat.6d8e0083f1a293c08b…
  p1-->>p0: [4] 1.020 s DNS Standard query response 0x1623 CNAME dnscat.6d8e0083f…
  p0->>p1: [5] 1.020 s DNS Standard query 0xf0dc MX dnscat.6ef00183f13af3065c948…
  p1-->>p0: [6] 1.020 s DNS Standard query response 0xf0dc MX dnscat.6ef00183f13a…
  p0->>p1: [7] 2.022 s DNS Standard query 0x168b TXT dnscat.3d1e0183f15acd83a9f2…
  p1-->>p0: [8] 2.023 s DNS Standard query response 0x168b TXT dnscat.3d1e0183f15…
  p0->>p1: [9] 3.024 s DNS Standard query 0x1ac8 MX dnscat.ebe20183f115601bc8925…
  p1-->>p0: [10] 3.025 s DNS Standard query response 0x1ac8 MX dnscat.ebe20183f11…
  p0->>p1: [11] 4.026 s DNS Standard query 0xdd27 MX dnscat.80d20183f1b9d295e2bb…
  p1-->>p0: [12] 4.027 s DNS Standard query response 0xdd27 MX dnscat.80d20183f1b…
  p0->>p1: [13] 5.028 s DNS Standard query 0x5397 MX dnscat.e5170183f106d027f25e…
  p1-->>p0: [14] 5.028 s DNS Standard query response 0x5397 MX dnscat.e5170183f10…
  p0->>p1: [15] 6.030 s DNS Standard query 0x487f TXT dnscat.3d030183f15c2088391…
  p1-->>p0: [16] 6.030 s DNS Standard query response 0x487f TXT dnscat.3d030183f1…
  p0->>p1: [17] 7.032 s DNS Standard query 0x96df CNAME dnscat.fd010183f1224ecf9…
  p1-->>p0: [18] 7.032 s DNS Standard query response 0x96df CNAME dnscat.fd010183…
  p0->>p1: [19] 8.034 s DNS Standard query 0xc245 CNAME dnscat.7b2c0183f1e605ccf…
  p1-->>p0: [20] 8.034 s DNS Standard query response 0xc245 CNAME dnscat.7b2c0183…
  p0->>p1: [21] 9.036 s DNS Standard query 0x2264 MX dnscat.bcc20183f1eebfc71ae7…
  p1-->>p0: [22] 9.036 s DNS Standard query response 0x2264 MX dnscat.bcc20183f1e…
  p0->>p1: [23] 10.038 s DNS Standard query 0x3887 TXT dnscat.2a510183f1cad56782…
  p1-->>p0: [24] 10.038 s DNS Standard query response 0x3887 TXT dnscat.2a510183f…
  p0->>p1: [25] 11.040 s DNS Standard query 0x6b24 TXT dnscat.1f9c0183f10cd8086c…
  p1-->>p0: [26] 11.040 s DNS Standard query response 0x6b24 TXT dnscat.1f9c0183f…
  p0->>p1: [27] 12.042 s DNS Standard query 0x5fc4 CNAME dnscat.15b20183f19a0c2c…
  p1-->>p0: [28] 12.042 s DNS Standard query response 0x5fc4 CNAME dnscat.15b2018…
  p0->>p1: [29] 13.044 s DNS Standard query 0x0031 TXT dnscat.e5790183f1fd0e6139…
  p1-->>p0: [30] 13.044 s DNS Standard query response 0x0031 TXT dnscat.e5790183f…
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
eth                                      frames:52 bytes:7090
  ip                                     frames:52 bytes:7090
    udp                                  frames:52 bytes:7090
      dns                                frames:52 bytes:7090
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                26 4303 bytes      26 2787 bytes      52 7090 bytes     0.000000000        24.0682
```

Packets (first 40 of 52) (`tshark -n -r attack-direct.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 215 Standard query 0x601f CNAME dnscat.c1960383f1000000003467b92ddd78cc95ae1d1bc292bc84d76f0161a69b.757b35608c4c83b77cb8590fa939d6cbb1b94eeba15add709c6 …
    2   0.065790   172.28.0.1 → 172.28.0.2   DNS 384 Standard query response 0x601f CNAME dnscat.c1960383f1000000003467b92ddd78cc95ae1d1bc292bc84d76f0161a69b.757b35608c4c83b77cb8590fa939d6cbb1b94eeba1 …
    3   1.019738   172.28.0.2 → 172.28.0.1   DNS 148 Standard query 0x1623 CNAME dnscat.6d8e0083f1a293c08bcb72000034429aa08a6a9f8c5df533c445e7d5b7fa.655c7c11e9d88d88f867
    4   1.020174   172.28.0.1 → 172.28.0.2   DNS 203 Standard query response 0x1623 CNAME dnscat.6d8e0083f1a293c08bcb72000034429aa08a6a9f8c5df533c445e7d5b7fa.655c7c11e9d88d88f867 CNAME dnscat.73dd0083 …
    5   1.020289   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xf0dc MX dnscat.6ef00183f13af3065c948f00016b8e7164
    6   1.020438   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0xf0dc MX dnscat.6ef00183f13af3065c948f00016b8e7164 MX 10 dnscat.3f350183f1649bfc4821d9ffff1d500a88
    7   2.022338   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x168b TXT dnscat.3d1e0183f15acd83a9f2dd00023191012c
    8   2.022779   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x168b TXT dnscat.3d1e0183f15acd83a9f2dd00023191012c TXT
    9   3.024327   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x1ac8 MX dnscat.ebe20183f115601bc892520003a81fc034
   10   3.024723   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0x1ac8 MX dnscat.ebe20183f115601bc892520003a81fc034 MX 10 dnscat.bdf20183f14dfee9e6e469ffff1d500a88
   11   4.026232   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xdd27 MX dnscat.80d20183f1b9d295e2bb4c000444ab7bce
   12   4.026581   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0xdd27 MX dnscat.80d20183f1b9d295e2bb4c000444ab7bce MX 10 dnscat.c7960183f1952b098d5b9dffff1d500a88
   13   5.028046   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x5397 MX dnscat.e5170183f106d027f25e100005c44a48d6
   14   5.028467   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0x5397 MX dnscat.e5170183f106d027f25e100005c44a48d6 MX 10 dnscat.dd2f0183f17f7204b28673ffff1d500a88
   15   6.030051   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x487f TXT dnscat.3d030183f15c20883911dc0006f52d4e96
   16   6.030365   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x487f TXT dnscat.3d030183f15c20883911dc0006f52d4e96 TXT
   17   7.031810   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x96df CNAME dnscat.fd010183f1224ecf9292990007dffe57fa
   18   7.032127   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0x96df CNAME dnscat.fd010183f1224ecf9292990007dffe57fa CNAME dnscat.5b960183f17e8adc833bceffff1d500a88
   19   8.033611   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xc245 CNAME dnscat.7b2c0183f1e605ccf92a2e0008e69678e0
   20   8.034012   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0xc245 CNAME dnscat.7b2c0183f1e605ccf92a2e0008e69678e0 CNAME dnscat.77e70183f1c8fcd9081c3effff1d500a88
   21   9.035652   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x2264 MX dnscat.bcc20183f1eebfc71ae7a90009b3959b26
   22   9.036053   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0x2264 MX dnscat.bcc20183f1eebfc71ae7a90009b3959b26 MX 10 dnscat.d7200183f12eb9c450ea12ffff1d500a88
   23  10.037694   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x3887 TXT dnscat.2a510183f1cad56782ca1f000a78483132
   24  10.038064   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x3887 TXT dnscat.2a510183f1cad56782ca1f000a78483132 TXT
   25  11.039569   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x6b24 TXT dnscat.1f9c0183f10cd8086cea99000be5446a83
   26  11.039947   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x6b24 TXT dnscat.1f9c0183f10cd8086cea99000be5446a83 TXT
   27  12.041580   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x5fc4 CNAME dnscat.15b20183f19a0c2c5a1c44000c218509b3
   28  12.041939   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0x5fc4 CNAME dnscat.15b20183f19a0c2c5a1c44000c218509b3 CNAME dnscat.04320183f1d54373b881deffff1d500a88
   29  13.043526   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x0031 TXT dnscat.e5790183f1fd0e6139f490000debaf7ec5
   30  13.043874   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x0031 TXT dnscat.e5790183f1fd0e6139f490000debaf7ec5 TXT
   31  14.045433   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x36b2 CNAME dnscat.beef0183f1051db001e641000e22d5e6c1
   32  14.045762   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0x36b2 CNAME dnscat.beef0183f1051db001e641000e22d5e6c1 CNAME dnscat.8e010183f1154a57b1e8a1ffff1d500a88
   33  15.047368   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x02ce TXT dnscat.a3190183f13555ee275d36000f6d409ad2
   34  15.047731   172.28.0.1 → 172.28.0.2   DNS 148 Standard query response 0x02ce TXT dnscat.a3190183f13555ee275d36000f6d409ad2 TXT
   35  16.049327   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xdc27 MX dnscat.9e5d0183f1f1f710bd263a0010c1d322ee
   36  16.049708   172.28.0.1 → 172.28.0.2   DNS 158 Standard query response 0xdc27 MX dnscat.9e5d0183f1f1f710bd263a0010c1d322ee MX 10 dnscat.a1a50183f1acabb3b58e6fffff1d500a88
   37  17.051434   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x68c7 CNAME dnscat.e63a0183f10b7f0db2d46300110b3d89ac
   38  17.051831   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0x68c7 CNAME dnscat.e63a0183f10b7f0db2d46300110b3d89ac CNAME dnscat.d55e0183f1f4ca12d0342fffff1d500a88
   39  18.053465   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xacbc CNAME dnscat.9e500183f1fb120b18e9e500125657941b
   40  18.053891   172.28.0.1 → 172.28.0.2   DNS 156 Standard query response 0xacbc CNAME dnscat.9e500183f1fb120b18e9e500125657941b CNAME dnscat.43ec0183f151c70701a670ffff1d500a88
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
  G->>V: attack-direct traffic
```

Real lab capture of mode attack-direct; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1071.004 Application Layer Protocol: DNS (attack.mitre.org/techniques/T1071/004/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0 && dns.qry.name matches \"^dnscat\\\\.\"", "min": 20, "claim": "WILDCARD_PREFIX dnscat. when no domain is set"},
  {"filter": "dns.flags.response == 1 && dns.count.answers > 0", "min": 10}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 52 frames (1..10000)
- PASS 'dns.flags.response == 0 && dns.qry.name matches "^dnscat\\."' matches 26 frame(s), expected 20..∞ [claim: WILDCARD_PREFIX dnscat. when no domain is set]
- PASS 'dns.flags.response == 1 && dns.count.answers > 0' matches 26 frame(s), expected 10..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-direct"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-direct.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-direct.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack-direct`
- **Environment:** `MODE=attack-direct`, `PCAP=attack-direct`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-direct.pcap udp port 53` (network of `service:victim`) |
| generator | `g2suri/tools:2` | `bash /lab/gen.sh attack-direct` |
| victim | `g2suri/tools:2` | `bash /lab/victim.sh attack-direct` |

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

Generator output (last 2 lines of [`attack-direct.generator.log`](attack-direct.generator.log)):

```text
[[ WARNING ]] :: Starting: /bin/sh -c '/bin/sh'
[[ WARNING ]] :: Started: /bin/sh (pid: 13)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-direct` with the copy as `<lab-dir>`. It regenerates `out/attack-direct.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
