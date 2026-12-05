# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:57:52Z; regenerate with: cyberlab doc <lab> benign.pcap -->

25 ordinary lookups including ip6.arpa, _msdcs GUID and one 32-char hex label; rules 342 and 343 stay silent.

| | |
|---|---|
| Mission | command-and-control over DNS with dnscat2 in its two addressing modes, plus ordinary lookups as benign |
| Standards | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| Lab | `mmt-g2-342-dnscat2` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:52Z |
| Frames | 26 (ether, pcap) |
| Duration | 23.423859 seconds (first packet 2026-12-05 20:57:23.454094 UTC) |
| Size | 3441 bytes |
| SHA-256 | `9bceae0114eaa07ea56dc4f1ac5876dee0cc0116dfd9a73ce892f9f0b507cfb0` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.27.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.27.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.27.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.27.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "25 frames" --> n1
  n1 -- "1 frame" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.27.0.2` | `02:7d:cb:db:f7:ac` | `generator` (built from `generator-image/`) | 25 | 1 | Docker, while the lab ran |
| Server | `172.27.0.1` | `62:13:aa:91:94:50` | `victim` (built from `victim-image/`) | 1 | 25 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

26 of 26 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.27.0.2
  participant p1 as Server<br/>172.27.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x8c6b A www.example.com OPT
  p1-->>p0: [2] 0.000 s DNS Standard query response 0x8c6b No such name A www.exa…
  p0->>p1: [3] 0.017 s DNS Standard query 0xc5e7 MX example.com OPT
  p0->>p1: [4] 1.034 s DNS Standard query 0x2ae5 PTR 4.3.2.1.in-addr.arpa OPT
  p0->>p1: [5] 2.054 s DNS Standard query 0x5daa PTR b.a.9.8.7.6.5.4.0.0.0.0.0.0…
  p0->>p1: [6] 3.071 s DNS Standard query 0x523c SRV _ldap._tcp.dc._msdcs.corp.e…
  p0->>p1: [7] 4.088 s DNS Standard query 0x6f8f CNAME 2e4a6b9c-1f3d-4e5a-9b7c-0…
  p0->>p1: [8] 5.105 s DNS Standard query 0xf58d A e1234.dscb.akamaiedge.net OPT
  p0->>p1: [9] 6.122 s DNS Standard query 0x1b50 A d1a2b3c4d5e6f7.cloudfront.net…
  p0->>p1: [10] 7.139 s DNS Standard query 0xfbfd A www.example.com OPT
  p0->>p1: [11] 8.156 s DNS Standard query 0x1213 MX example.com OPT
  p0->>p1: [12] 9.173 s DNS Standard query 0x7f5e PTR 4.3.2.1.in-addr.arpa OPT
  p0->>p1: [13] 10.190 s DNS Standard query 0x35de PTR b.a.9.8.7.6.5.4.0.0.0.0.0…
  p0->>p1: [14] 11.210 s DNS Standard query 0x14ed SRV _ldap._tcp.dc._msdcs.corp…
  p0->>p1: [15] 12.230 s DNS Standard query 0x582e CNAME 2e4a6b9c-1f3d-4e5a-9b7c…
  p0->>p1: [16] 13.247 s DNS Standard query 0xb486 A e1234.dscb.akamaiedge.net O…
  p0->>p1: [17] 14.264 s DNS Standard query 0x3fe4 A d1a2b3c4d5e6f7.cloudfront.n…
  p0->>p1: [18] 15.284 s DNS Standard query 0x112f A www.example.com OPT
  p0->>p1: [19] 16.301 s DNS Standard query 0x3ec3 MX example.com OPT
  p0->>p1: [20] 17.318 s DNS Standard query 0xbaf7 PTR 4.3.2.1.in-addr.arpa OPT
  p0->>p1: [21] 18.335 s DNS Standard query 0x430b PTR b.a.9.8.7.6.5.4.0.0.0.0.0…
  p0->>p1: [22] 19.355 s DNS Standard query 0xa3b6 SRV _ldap._tcp.dc._msdcs.corp…
  p0->>p1: [23] 20.364 s DNS Standard query 0x9644 CNAME 2e4a6b9c-1f3d-4e5a-9b7c…
  p0->>p1: [24] 21.384 s DNS Standard query 0xb4a9 A e1234.dscb.akamaiedge.net O…
  p0->>p1: [25] 22.404 s DNS Standard query 0x4e9f A d1a2b3c4d5e6f7.cloudfront.n…
  p0->>p1: [26] 23.424 s DNS Standard query 0x2b03 TXT 0123456789abcdef012345678…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"]
  y-axis "frames"
  bar [3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 26
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:26 bytes:3001
  ip                                     frames:26 bytes:3001
    udp                                  frames:26 bytes:3001
      dns                                frames:26 bytes:3001
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.27.0.2           <-> 172.27.0.1                 1 75 bytes       25 2926 bytes      26 3001 bytes     0.000000000        23.4239
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.27.0.2 → 172.27.0.1   DNS 98 Standard query 0x8c6b A www.example.com OPT
    2   0.000480   172.27.0.1 → 172.27.0.2   DNS 75 Standard query response 0x8c6b No such name A www.example.com
    3   0.017215   172.27.0.2 → 172.27.0.1   DNS 94 Standard query 0xc5e7 MX example.com OPT
    4   1.033832   172.27.0.2 → 172.27.0.1   DNS 103 Standard query 0x2ae5 PTR 4.3.2.1.in-addr.arpa OPT
    5   2.053790   172.27.0.2 → 172.27.0.1   DNS 163 Standard query 0x5daa PTR b.a.9.8.7.6.5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa OPT
    6   3.071080   172.27.0.2 → 172.27.0.1   DNS 116 Standard query 0x523c SRV _ldap._tcp.dc._msdcs.corp.example OPT
    7   4.087943   172.27.0.2 → 172.27.0.1   DNS 139 Standard query 0x6f8f CNAME 2e4a6b9c-1f3d-4e5a-9b7c-0d1e2f3a4b5c._msdcs.corp.example OPT
    8   5.105174   172.27.0.2 → 172.27.0.1   DNS 108 Standard query 0xf58d A e1234.dscb.akamaiedge.net OPT
    9   6.121766   172.27.0.2 → 172.27.0.1   DNS 112 Standard query 0x1b50 A d1a2b3c4d5e6f7.cloudfront.net OPT
   10   7.139083   172.27.0.2 → 172.27.0.1   DNS 98 Standard query 0xfbfd A www.example.com OPT
   11   8.155653   172.27.0.2 → 172.27.0.1   DNS 94 Standard query 0x1213 MX example.com OPT
   12   9.172939   172.27.0.2 → 172.27.0.1   DNS 103 Standard query 0x7f5e PTR 4.3.2.1.in-addr.arpa OPT
   13  10.190020   172.27.0.2 → 172.27.0.1   DNS 163 Standard query 0x35de PTR b.a.9.8.7.6.5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa OPT
   14  11.210242   172.27.0.2 → 172.27.0.1   DNS 116 Standard query 0x14ed SRV _ldap._tcp.dc._msdcs.corp.example OPT
   15  12.230426   172.27.0.2 → 172.27.0.1   DNS 139 Standard query 0x582e CNAME 2e4a6b9c-1f3d-4e5a-9b7c-0d1e2f3a4b5c._msdcs.corp.example OPT
   16  13.246920   172.27.0.2 → 172.27.0.1   DNS 108 Standard query 0xb486 A e1234.dscb.akamaiedge.net OPT
   17  14.264131   172.27.0.2 → 172.27.0.1   DNS 112 Standard query 0x3fe4 A d1a2b3c4d5e6f7.cloudfront.net OPT
   18  15.284099   172.27.0.2 → 172.27.0.1   DNS 98 Standard query 0x112f A www.example.com OPT
   19  16.300722   172.27.0.2 → 172.27.0.1   DNS 94 Standard query 0x3ec3 MX example.com OPT
   20  17.317559   172.27.0.2 → 172.27.0.1   DNS 103 Standard query 0xbaf7 PTR 4.3.2.1.in-addr.arpa OPT
   21  18.334740   172.27.0.2 → 172.27.0.1   DNS 163 Standard query 0x430b PTR b.a.9.8.7.6.5.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa OPT
   22  19.355336   172.27.0.2 → 172.27.0.1   DNS 116 Standard query 0xa3b6 SRV _ldap._tcp.dc._msdcs.corp.example OPT
   23  20.364399   172.27.0.2 → 172.27.0.1   DNS 139 Standard query 0x9644 CNAME 2e4a6b9c-1f3d-4e5a-9b7c-0d1e2f3a4b5c._msdcs.corp.example OPT
   24  21.384051   172.27.0.2 → 172.27.0.1   DNS 108 Standard query 0xb4a9 A e1234.dscb.akamaiedge.net OPT
   25  22.403955   172.27.0.2 → 172.27.0.1   DNS 112 Standard query 0x4e9f A d1a2b3c4d5e6f7.cloudfront.net OPT
   26  23.423859   172.27.0.2 → 172.27.0.1   DNS 127 Standard query 0x2b03 TXT 0123456789abcdef0123456789abcdef.example.org OPT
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
  participant C as generator (dig)
  participant S as victim
  C->>S: 25 ordinary lookups
```

### References

- [T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [dnscat2 doc/protocol.md](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 0", "min": 20},
  {"filter": "dns.qry.name contains \"dnscat\"", "max": 0},
  {"filter": "dns.qry.name contains \"tunnel.example\"", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 26 frames (1..10000)
- PASS 'dns.flags.response == 0' matches 25 frame(s), expected 20..∞
- PASS 'dns.qry.name contains "dnscat"' matches 0 frame(s), expected 0..0
- PASS 'dns.qry.name contains "tunnel.example"' matches 0 frame(s), expected 0..0

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real dnscat2 client and server
- **Server/client:** dnscat2 42f8d78 (server on ruby:3.3, client built on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e); dig (Debian 12)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 53` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim benign` |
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

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-342-dnscat2`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
