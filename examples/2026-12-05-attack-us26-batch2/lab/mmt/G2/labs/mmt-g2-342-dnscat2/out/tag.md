# tag.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:56:42Z; regenerate with: cyberlab doc <lab> tag.pcap -->

Tag mode: dnscat.<hex> queries, at least 10 in 10 s; rule 342: first label dnscat; fires.

| | |
|---|---|
| Mission | command-and-control over DNS with dnscat2 in its two addressing modes, plus ordinary lookups as benign |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `mmt-g2-342-dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:56:41Z |
| Frames | 40 (ether, pcap) |
| Duration | 19.083947 seconds (first packet 2026-12-05 20:56:17.479035 UTC) |
| Size | 9264 bytes |
| SHA-256 | `c7466ebd3993017ded649103006def1033b3b277adc23536ea9ddf1395f36980` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.27.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.27.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.27.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "20 frames" --> n1
  n1 -- "20 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.27.0.2` | `d2:9d:3e:e2:0b:fc` | `generator` (built from `generator-image/`) | 20 | 20 | Docker, while the lab ran |
| Victim | `172.27.0.1` | `5e:e5:55:07:3b:f8` | `victim` (built from `victim-image/`) | 20 | 20 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) | Application Layer Protocol: DNS (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** dnscat2 doc/protocol.md (hex encoding, tag prefix or domain postfix, TXT/CNAME/MX/A/AAAA) → the real client talks straight to the real server

## What it contains

- **Protocol:** DNS over UDP 53
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 342 (dnscat. tag) and 343 (hex-label tunnel queries)
- **Mission scope:** DNS tunnelling with dnscat2 (client and server), for mmt-security rules
- **Requested:** 2026-12-05: issue #91 batch 2 → tag.pcap, domain.pcap, benign.pcap

### Exchange

30 of 40 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.27.0.2
  participant p1 as Victim<br/>172.27.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x1d7a TXT dnscat.b4ad035e8c0000000095…
  p1-->>p0: [2] 0.096 s DNS Standard query response 0x1d7a No such name TXT dnsca…
  p0->>p1: [3] 1.047 s DNS Standard query 0xa51c CNAME dnscat.48be035e8c00000000…
  p1-->>p0: [4] 1.048 s DNS Standard query response 0xa51c No such name CNAME dns…
  p0->>p1: [5] 2.050 s DNS Standard query 0xe020 TXT dnscat.fde3035e8c0000000095…
  p1-->>p0: [6] 2.050 s DNS Standard query response 0xe020 No such name TXT dnsca…
  p0->>p1: [7] 3.052 s DNS Standard query 0x3b82 MX dnscat.5de8035e8c00000000956…
  p1-->>p0: [8] 3.053 s DNS Standard query response 0x3b82 No such name MX dnscat…
  p0->>p1: [9] 4.054 s DNS Standard query 0x93de CNAME dnscat.f36f035e8c00000000…
  p1-->>p0: [10] 4.054 s DNS Standard query response 0x93de No such name CNAME dn…
  p0->>p1: [11] 5.056 s DNS Standard query 0x0ee8 MX dnscat.8c8e035e8c0000000095…
  p1-->>p0: [12] 5.056 s DNS Standard query response 0x0ee8 No such name MX dnsca…
  p0->>p1: [13] 6.058 s DNS Standard query 0x62de MX dnscat.3ccd035e8c0000000095…
  p1-->>p0: [14] 6.058 s DNS Standard query response 0x62de No such name MX dnsca…
  p0->>p1: [15] 7.059 s DNS Standard query 0x671c TXT dnscat.5a63035e8c000000009…
  p1-->>p0: [16] 7.060 s DNS Standard query response 0x671c No such name TXT dnsc…
  p0->>p1: [17] 8.061 s DNS Standard query 0x6782 TXT dnscat.13af035e8c000000009…
  p1-->>p0: [18] 8.062 s DNS Standard query response 0x6782 No such name TXT dnsc…
  p0->>p1: [19] 9.065 s DNS Standard query 0x8daa CNAME dnscat.cfac035e8c0000000…
  p1-->>p0: [20] 9.065 s DNS Standard query response 0x8daa No such name CNAME dn…
  p0->>p1: [21] 10.066 s DNS Standard query 0x268d TXT dnscat.94b3035e8c00000000…
  p1-->>p0: [22] 10.067 s DNS Standard query response 0x268d No such name TXT dns…
  p0->>p1: [23] 11.068 s DNS Standard query 0x69af TXT dnscat.05ca035e8c00000000…
  p1-->>p0: [24] 11.069 s DNS Standard query response 0x69af No such name TXT dns…
  p0->>p1: [25] 12.070 s DNS Standard query 0x3897 TXT dnscat.39f5035e8c00000000…
  p1-->>p0: [26] 12.071 s DNS Standard query response 0x3897 No such name TXT dns…
  p0->>p1: [27] 13.072 s DNS Standard query 0x8c28 CNAME dnscat.780a035e8c000000…
  p1-->>p0: [28] 13.073 s DNS Standard query response 0x8c28 No such name CNAME d…
  p0->>p1: [29] 14.074 s DNS Standard query 0x62fd MX dnscat.9f36035e8c000000009…
  p1-->>p0: [30] 14.075 s DNS Standard query response 0x62fd No such name MX dnsc…
  Note over p0,p1: 10 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 40
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:40 bytes:8600
  ip                                     frames:40 bytes:8600
    udp                                  frames:40 bytes:8600
      dns                                frames:40 bytes:8600
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                20 4300 bytes      20 4300 bytes      40 8600 bytes     0.000000000        19.0839
```

Packets (`tshark -n -r tag.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x1d7a TXT dnscat.b4ad035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
    2   0.095507   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x1d7a No such name TXT dnscat.b4ad035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
    3   1.047029   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xa51c CNAME dnscat.48be035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebef …
    4   1.048260   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xa51c No such name CNAME dnscat.48be035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042ab …
    5   2.049871   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xe020 TXT dnscat.fde3035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
    6   2.050418   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xe020 No such name TXT dnscat.fde3035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
    7   3.052004   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x3b82 MX dnscat.5de8035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc49 …
    8   3.052559   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x3b82 No such name MX dnscat.5de8035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf …
    9   4.054013   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x93de CNAME dnscat.f36f035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebef …
   10   4.054384   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x93de No such name CNAME dnscat.f36f035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042ab …
   11   5.055892   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x0ee8 MX dnscat.8c8e035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc49 …
   12   5.056247   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x0ee8 No such name MX dnscat.8c8e035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf …
   13   6.057713   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x62de MX dnscat.3ccd035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc49 …
   14   6.058096   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x62de No such name MX dnscat.3ccd035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf …
   15   7.059453   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x671c TXT dnscat.5a63035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   16   7.059817   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x671c No such name TXT dnscat.5a63035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   17   8.061478   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x6782 TXT dnscat.13af035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   18   8.061869   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x6782 No such name TXT dnscat.13af035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   19   9.064638   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x8daa CNAME dnscat.cfac035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebef …
   20   9.065023   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x8daa No such name CNAME dnscat.cfac035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042ab …
   21  10.066499   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x268d TXT dnscat.94b3035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   22  10.066922   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x268d No such name TXT dnscat.94b3035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   23  11.068446   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x69af TXT dnscat.05ca035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   24  11.068991   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x69af No such name TXT dnscat.05ca035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   25  12.070403   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x3897 TXT dnscat.39f5035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   26  12.070810   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x3897 No such name TXT dnscat.39f5035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   27  13.072260   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x8c28 CNAME dnscat.780a035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebef …
   28  13.072644   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x8c28 No such name CNAME dnscat.780a035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042ab …
   29  14.074327   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x62fd MX dnscat.9f36035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc49 …
   30  14.074694   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x62fd No such name MX dnscat.9f36035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf …
   31  15.076200   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xc17d CNAME dnscat.e30d035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebef …
   32  15.076562   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xc17d No such name CNAME dnscat.e30d035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042ab …
   33  16.078032   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xcb74 MX dnscat.ac0b035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc49 …
   34  16.078385   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xcb74 No such name MX dnscat.ac0b035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf …
   35  17.079782   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xef45 TXT dnscat.f806035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   36  17.080221   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xef45 No such name TXT dnscat.f806035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   37  18.081791   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0xfdfd TXT dnscat.a2af035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   38  18.082159   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0xfdfd No such name TXT dnscat.a2af035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
   39  19.083562   172.27.0.2 → 172.27.0.1   DNS 215 Standard query 0x79cd TXT dnscat.b008035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abeaf886dc29fda59207ebefc4 …
   40  19.083947   172.27.0.1 → 172.27.0.2   DNS 215 Standard query response 0x79cd No such name TXT dnscat.b008035e8c000000009566baa1dff668e19151e40c6312d9876544efb196.b45ca7205cfe9abd65fc4591042abea …
```

</details>

## Mechanism: DNS command and control with dnscat2 (T1071.004)

**Who is who:** the implant is the lab's `generator` service (dnscat2 C client); the C2 server is the `victim` service (dnscat2 Ruby server on UDP 53). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Implant (dnscat2 client)
  participant S as C2 server (dnscat2 server)
  loop poll about every second
    C->>S: TXT/CNAME/MX? dnscat.<hex> or <hex>.tunnel.example
    S-->>C: answer carrying hex-encoded data
  end
```

dnscat2 carries its own reliable session protocol inside DNS names: every message is hex-encoded and either prefixed with the tag "dnscat." (sent straight to the server) or followed by the attacker's domain (reaching the server through the resolver hierarchy). The client polls continuously, so a host sends many queries with long all-hex labels to one domain. A detector keys on the dnscat tag, or on repeated long hex labels under one base domain.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (dnscat --dns server=)
  participant S as victim (dnscat2.rb)
  C->>S: dnscat.<hex> queries for 20 s
```

### References

- [T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [dnscat2 doc/protocol.md](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0 && dns.qry.name matches \"^dnscat\\\\.[0-9a-fA-F.]+$\"", "min": 10, "claim": "tag mode: dnscat.<hex> queries"},
  {"filter": "dns.flags.response == 0", "window": 10, "min": 10, "claim": "client polls at least once per second"},
  {"filter": "dns", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 40 frames (1..10000)
- PASS 'dns.flags.response == 0 && dns.qry.name matches "^dnscat\\.[0-9a-fA-F.]+$"' matches 20 frame(s), expected 10..∞ [claim: tag mode: dnscat.<hex> queries]
- PASS 'dns.flags.response == 0' matches 20 frame(s), at most 10 in any 10 s window, expected 10..∞ in 10 s [claim: client polls at least once per second]
- PASS 'dns' matches 40 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode tag"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/tag.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/tag.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real dnscat2 client and server
- **Server/client:** dnscat2 42f8d78 (server on ruby:3.3, client built on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e); dig (Debian 12)
- **Command:** `cyberlab run <lab> tag`
- **Environment:** `MODE=tag`, `PCAP=tag`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/tag.pcap udp port 53` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim tag` |
| victim | built from `victim-image/Dockerfile` | `ruby /opt/dnscat2/server/dnscat2.rb --dns host=0.0.0.0,port=53,domain=tunnel.example --secret=labsecret0 --no-cache` |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| generator | `generator-image/Dockerfile` | https://github.com/iagox86/dnscat2/archive/42f8d783488836c0e24ff25571684170be0a0cc2.tar.gz | `sha256:6cd434471312a00999014fb5f1f52465b1414669baef2436896189798617f91d` | 42f8d783488836c0e24ff25571684170be0a0cc2 | https://github.com/iagox86/dnscat2 |
| victim | `victim-image/Dockerfile` | https://github.com/iagox86/dnscat2/archive/42f8d783488836c0e24ff25571684170be0a0cc2.tar.gz | `sha256:6cd434471312a00999014fb5f1f52465b1414669baef2436896189798617f91d` | 42f8d783488836c0e24ff25571684170be0a0cc2 | https://github.com/iagox86/dnscat2 |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-342-dnscat2-victim:latest` | `sha256:4072a07050ce` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-342-dnscat2-generator:latest` | `sha256:d2b491394212` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |
| base `ruby:3.3@sha256:21e6a5125535e13999143c49b6471f68c92a74d8faad0a3541c51b11de0266ad` | `sha256:a2d56d07bd5c` | `ruby@sha256:21e6a5125535e13999143c49b6471f68c92a74d8faad0a3541c51b11de0266ad` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `0f9bfda11c60a52d…` | same |
| [`gen.sh`](../gen.sh) | `5a185790328b551e…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `bafe3c359494236b…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `16f9e212abba642c…` | same |

Generator output (last 15 lines of [`tag.generator.log`](tag.generator.log)):

```text
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
[[ ERROR ]] :: DNS: RCODE_NAME_ERROR
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-342-dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> tag` with the copy as `<lab-dir>`. It regenerates `out/tag.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
