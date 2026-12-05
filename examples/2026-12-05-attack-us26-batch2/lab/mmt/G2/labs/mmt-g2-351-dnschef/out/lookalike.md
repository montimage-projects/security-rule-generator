# lookalike.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:51:24Z; regenerate with: cyberlab doc <lab> lookalike.pcap -->

Dnsmasq defaults (local-ttl 0), same queries; informational: rule 351 is expected to fire unless the EDNS check separates it.

| | |
|---|---|
| Mission | spoofed DNS answers from dnschef redirecting a victim's lookups to a malicious IP, plus the same lookups answered normally |
| Standards | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) |
| Lab | `mmt-g2-351-dnschef` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:51:23Z |
| Frames | 24 (ether, pcap) |
| Duration | 2.203285 seconds (first packet 2026-12-05 20:51:15.986317 UTC) |
| Size | 2718 bytes |
| SHA-256 | `5c58cdaeeddfc7ba35901c9a94cf784467adc74d7dfd2f881876e257f412e82f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, built from `generator-image/`) talks to **Server `172.28.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "12 frames" --> n1
  n1 -- "12 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `6a:2f:df:25:e3:30` | `generator` (built from `generator-image/`) | 12 | 12 | Docker, while the lab ran |
| Server | `172.28.0.1` | `2e:1b:7e:02:55:24` | `victim` (built from `victim-image/`) | 12 | 12 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) | Transmitted Data Manipulation (attack.mitre.org, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** dnschef README/source: --fakeip with --fakedomains cooks A answers → dnschef at a pinned commit answers the victim

## What it contains

- **Protocol:** DNS over UDP 53
- **Made for:** mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rule 351
- **Mission scope:** DNS response spoofing with dnschef (rogue resolver) vs dnsmasq, for an mmt-security rule
- **Requested:** 2026-12-05: issue #91 batch 2 → attack.pcap, benign.pcap, lookalike.pcap

### Exchange

24 of 24 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x29ac A bank.example OPT
  p1-->>p0: [2] 0.000 s DNS Standard query response 0x29ac A bank.example A 192.0…
  p0->>p1: [3] 0.020 s DNS Standard query 0x2fd5 A www.bank.example OPT
  p1-->>p0: [4] 0.020 s DNS Standard query response 0x2fd5 A www.bank.example A 1…
  p0->>p1: [5] 0.039 s DNS Standard query 0x31d6 A login.bank.example OPT
  p1-->>p0: [6] 0.039 s DNS Standard query response 0x31d6 A login.bank.example A…
  p0->>p1: [7] 0.055 s DNS Standard query 0xe713 A www.bank.example
  p1-->>p0: [8] 0.055 s DNS Standard query response 0xe713 A www.bank.example A 1…
  p0->>p1: [9] 1.075 s DNS Standard query 0x3eed A bank.example OPT
  p1-->>p0: [10] 1.075 s DNS Standard query response 0x3eed A bank.example A 192.…
  p0->>p1: [11] 1.092 s DNS Standard query 0x6da4 A www.bank.example OPT
  p1-->>p0: [12] 1.092 s DNS Standard query response 0x6da4 A www.bank.example A …
  p0->>p1: [13] 1.108 s DNS Standard query 0x8be0 A login.bank.example OPT
  p1-->>p0: [14] 1.108 s DNS Standard query response 0x8be0 A login.bank.example …
  p0->>p1: [15] 1.128 s DNS Standard query 0x4163 A www.bank.example
  p1-->>p0: [16] 1.128 s DNS Standard query response 0x4163 A www.bank.example A …
  p0->>p1: [17] 2.146 s DNS Standard query 0x0141 A bank.example OPT
  p1-->>p0: [18] 2.146 s DNS Standard query response 0x0141 A bank.example A 192.…
  p0->>p1: [19] 2.166 s DNS Standard query 0x82bc A www.bank.example OPT
  p1-->>p0: [20] 2.166 s DNS Standard query response 0x82bc A www.bank.example A …
  p0->>p1: [21] 2.183 s DNS Standard query 0x1bb0 A login.bank.example OPT
  p1-->>p0: [22] 2.183 s DNS Standard query response 0x1bb0 A login.bank.example …
  p0->>p1: [23] 2.203 s DNS Standard query 0x0e6a A www.bank.example
  p1-->>p0: [24] 2.203 s DNS Standard query response 0x0e6a A www.bank.example A …
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2"]
  y-axis "frames"
  bar [8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:24 bytes:2310
  ip                                     frames:24 bytes:2310
    udp                                  frames:24 bytes:2310
      dns                                frames:24 bytes:2310
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                12 1197 bytes      12 1113 bytes      24 2310 bytes     0.000000000         2.2033
```

Packets (`tshark -n -r lookalike.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0x29ac A bank.example OPT
    2   0.000068   172.28.0.1 → 172.28.0.2   DNS 99 Standard query response 0x29ac A bank.example A 192.0.2.10 OPT
    3   0.019781   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x2fd5 A www.bank.example OPT
    4   0.019867   172.28.0.1 → 172.28.0.2   DNS 103 Standard query response 0x2fd5 A www.bank.example A 192.0.2.10 OPT
    5   0.038998   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x31d6 A login.bank.example OPT
    6   0.039097   172.28.0.1 → 172.28.0.2   DNS 105 Standard query response 0x31d6 A login.bank.example A 192.0.2.11 OPT
    7   0.055344   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0xe713 A www.bank.example
    8   0.055427   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0xe713 A www.bank.example A 192.0.2.10
    9   1.075225   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0x3eed A bank.example OPT
   10   1.075311   172.28.0.1 → 172.28.0.2   DNS 99 Standard query response 0x3eed A bank.example A 192.0.2.10 OPT
   11   1.091716   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x6da4 A www.bank.example OPT
   12   1.091802   172.28.0.1 → 172.28.0.2   DNS 103 Standard query response 0x6da4 A www.bank.example A 192.0.2.10 OPT
   13   1.108352   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x8be0 A login.bank.example OPT
   14   1.108447   172.28.0.1 → 172.28.0.2   DNS 105 Standard query response 0x8be0 A login.bank.example A 192.0.2.11 OPT
   15   1.128102   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0x4163 A www.bank.example
   16   1.128176   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x4163 A www.bank.example A 192.0.2.10
   17   2.145900   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0x0141 A bank.example OPT
   18   2.145985   172.28.0.1 → 172.28.0.2   DNS 99 Standard query response 0x0141 A bank.example A 192.0.2.10 OPT
   19   2.166346   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x82bc A www.bank.example OPT
   20   2.166463   172.28.0.1 → 172.28.0.2   DNS 103 Standard query response 0x82bc A www.bank.example A 192.0.2.10 OPT
   21   2.183309   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x1bb0 A login.bank.example OPT
   22   2.183404   172.28.0.1 → 172.28.0.2   DNS 105 Standard query response 0x1bb0 A login.bank.example A 192.0.2.11 OPT
   23   2.203167   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0x0e6a A www.bank.example
   24   2.203285   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x0e6a A www.bank.example A 192.0.2.10
```

</details>

## Mechanism: DNS response spoofing with dnschef (T1565.002)

**Who is who:** the victim's resolver client is the lab's `generator` service (dig); the DNS server is the `victim` service: dnschef in the attack trace, dnsmasq in the benign and lookalike traces. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant C as Victim host (dig)
  participant D as dnschef (UDP 53)
  C->>D: A? www.bank.example (EDNS OPT)
  D-->>C: A 192.0.2.66, AA=1, RA=1, TTL 0, no OPT
```

dnschef is a DNS proxy that answers chosen names with attacker-chosen records ("cooked" answers) and forwards the rest. It builds each cooked reply as DNSRecord(DNSHeader(id, bitmap, qr=1, aa=1, ra=1), q=query) with RR(qname, type, rdata) and no ttl argument, so dnslib's default ttl=0 is used and no authority or additional record (not even the EDNS OPT the client sent) is returned. A detector keys on that combination: authoritative answer, TTL 0, empty authority and additional sections.

### In this trace

```mermaid
sequenceDiagram
  participant C as generator (dig)
  participant D as victim (dnsmasq defaults)
  C->>D: the same 12 queries
  D-->>C: host records, TTL 0
```

### References

- [T1565.002 Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002/)
- [dnschef.py](https://github.com/iphelix/dnschef/blob/master/dnschef.py)
- [dnslib RR (ttl=0 default)](https://github.com/paulc/dnslib/blob/master/dnslib/dns.py)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 1 && dns.a", "min": 12},
  {"filter": "dns", "min": 1, "endpoints": 2},
  {"filter": "dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.resp.ttl == 0", "min": 1, "claim": "dnsmasq default local-ttl 0: the known look-alike"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 24 frames (1..10000)
- PASS 'dns.flags.response == 1 && dns.a' matches 12 frame(s), expected 12..∞
- PASS 'dns' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.resp.ttl == 0' matches 12 frame(s), expected 1..∞ [claim: dnsmasq default local-ttl 0: the known look-alike]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode lookalike"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/lookalike.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/lookalike.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real dnschef and dnsmasq answering real dig queries
- **Server/client:** dnschef a395411 with dnslib 0.9.25 and dnsmasq 2.89 (Debian 12) on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dig (bind9-dnsutils, Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> lookalike`
- **Environment:** `MODE=lookalike`, `PCAP=lookalike`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/lookalike.pcap udp port 53` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim lookalike` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/victim.sh lookalike` |

Source-build inputs recorded from the built images' Dockerfiles:

| Service | Dockerfile | ADD URL | --checksum | image.revision | image.source |
|---|---|---|---|---|---|
| victim | `victim-image/Dockerfile` | https://github.com/iphelix/dnschef/archive/a395411ae1f5c262d0b80d06a45a445f696f3243.tar.gz | `sha256:d0411d5dbdb71b7b9f4f4b6bef54f3edb0e2ccd49c609adf03c2063c345ecf04` | a395411ae1f5c262d0b80d06a45a445f696f3243 | https://github.com/iphelix/dnschef |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-351-dnschef-generator:latest` | `sha256:42afc86b10c7` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab-mmt-g2-351-dnschef-victim:latest` | `sha256:6f9213fe1a10` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |
| base `python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `2e8dda204a8665ca…` | same |
| [`gen.sh`](../gen.sh) | `51827122cd4bdc56…` | same |
| [`victim.sh`](../victim.sh) | `ce2de8d267a4f2ad…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `b48da303acfea17e…` | same |
| [`victim-image/Dockerfile`](../victim-image/Dockerfile) | `83ff83cc50b92c77…` | same |

Generator output (last 15 lines of [`lookalike.generator.log`](lookalike.generator.log)):

```text
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 3690
;; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;www.bank.example.		IN	A

;; ANSWER SECTION:
www.bank.example.	0	IN	A	192.0.2.10

;; Query time: 1 msec
;; SERVER: 172.28.0.1#53(172.28.0.1) (UDP)
;; WHEN: Sat Dec 05 20:51:18 UTC 2026
;; MSG SIZE  rcvd: 50
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-351-dnschef`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> lookalike` with the copy as `<lab-dir>`. It regenerates `out/lookalike.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
