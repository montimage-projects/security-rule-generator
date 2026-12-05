# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:50:54Z; regenerate with: cyberlab doc <lab> attack.pcap -->

--fakeip: 12 A answers with 192.0.2.66, AA=1, TTL 0, no additional records; rule 351: AA response, first answer TTL 0, no authority and no additional records; fires.

| | |
|---|---|
| Mission | spoofed DNS answers from dnschef redirecting a victim's lookups to a malicious IP, plus the same lookups answered normally |
| Standards | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) |
| Lab | `mmt-g2-351-dnschef` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:50:53Z |
| Frames | 24 (ether, pcap) |
| Duration | 2.196453 seconds (first packet 2026-12-05 20:50:36.302134 UTC) |
| Size | 2619 bytes |
| SHA-256 | `e11d2207a4bc9f6e798fec802cb65676bc5d19955ececf15e03e5987ea6eb6b2` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, built from `generator-image/`) attacks **Victim `172.28.0.1`** (lab service `victim`, built from `victim-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>built from generator-image/"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>built from victim-image/"]
  end
  n0 -- "12 frames" --> n1
  n1 -- "12 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `5e:44:37:c8:95:2c` | `generator` (built from `generator-image/`) | 12 | 12 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `ca:2e:f5:88:5e:5d` | `victim` (built from `victim-image/`) | 12 | 12 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

24 of 24 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0xc85b A bank.example OPT
  p1-->>p0: [2] 0.004 s DNS Standard query response 0xc85b A bank.example A 192.0…
  p0->>p1: [3] 0.020 s DNS Standard query 0x7e51 A www.bank.example OPT
  p1-->>p0: [4] 0.021 s DNS Standard query response 0x7e51 A www.bank.example A 1…
  p0->>p1: [5] 0.040 s DNS Standard query 0xa5b8 A login.bank.example OPT
  p1-->>p0: [6] 0.041 s DNS Standard query response 0xa5b8 A login.bank.example A…
  p0->>p1: [7] 0.060 s DNS Standard query 0x00f6 A www.bank.example
  p1-->>p0: [8] 0.061 s DNS Standard query response 0x00f6 A www.bank.example A 1…
  p0->>p1: [9] 1.077 s DNS Standard query 0xf8c1 A bank.example OPT
  p1-->>p0: [10] 1.078 s DNS Standard query response 0xf8c1 A bank.example A 192.…
  p0->>p1: [11] 1.097 s DNS Standard query 0xabce A www.bank.example OPT
  p1-->>p0: [12] 1.097 s DNS Standard query response 0xabce A www.bank.example A …
  p0->>p1: [13] 1.114 s DNS Standard query 0x5dcc A login.bank.example OPT
  p1-->>p0: [14] 1.114 s DNS Standard query response 0x5dcc A login.bank.example …
  p0->>p1: [15] 1.120 s DNS Standard query 0x4329 A www.bank.example
  p1-->>p0: [16] 1.120 s DNS Standard query response 0x4329 A www.bank.example A …
  p0->>p1: [17] 2.138 s DNS Standard query 0x59eb A bank.example OPT
  p1-->>p0: [18] 2.138 s DNS Standard query response 0x59eb A bank.example A 192.…
  p0->>p1: [19] 2.157 s DNS Standard query 0x3c67 A www.bank.example OPT
  p1-->>p0: [20] 2.158 s DNS Standard query response 0x3c67 A www.bank.example A …
  p0->>p1: [21] 2.175 s DNS Standard query 0xd170 A login.bank.example OPT
  p1-->>p0: [22] 2.175 s DNS Standard query response 0xd170 A login.bank.example …
  p0->>p1: [23] 2.196 s DNS Standard query 0xa6f8 A www.bank.example
  p1-->>p0: [24] 2.196 s DNS Standard query response 0xa6f8 A www.bank.example A …
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1"]
  y-axis "frames"
  bar [8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]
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
eth                                      frames:24 bytes:2211
  ip                                     frames:24 bytes:2211
    udp                                  frames:24 bytes:2211
      dns                                frames:24 bytes:2211
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                12 1098 bytes      12 1113 bytes      24 2211 bytes     0.000000000         2.1965
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0xc85b A bank.example OPT
    2   0.003556   172.28.0.1 → 172.28.0.2   DNS 88 Standard query response 0xc85b A bank.example A 192.0.2.66
    3   0.020232   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x7e51 A www.bank.example OPT
    4   0.020911   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x7e51 A www.bank.example A 192.0.2.66
    5   0.040108   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xa5b8 A login.bank.example OPT
    6   0.040595   172.28.0.1 → 172.28.0.2   DNS 94 Standard query response 0xa5b8 A login.bank.example A 192.0.2.66
    7   0.059960   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0x00f6 A www.bank.example
    8   0.060516   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x00f6 A www.bank.example A 192.0.2.66
    9   1.077286   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0xf8c1 A bank.example OPT
   10   1.077972   172.28.0.1 → 172.28.0.2   DNS 88 Standard query response 0xf8c1 A bank.example A 192.0.2.66
   11   1.096692   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0xabce A www.bank.example OPT
   12   1.097213   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0xabce A www.bank.example A 192.0.2.66
   13   1.113818   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0x5dcc A login.bank.example OPT
   14   1.114431   172.28.0.1 → 172.28.0.2   DNS 94 Standard query response 0x5dcc A login.bank.example A 192.0.2.66
   15   1.120021   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0x4329 A www.bank.example
   16   1.120486   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x4329 A www.bank.example A 192.0.2.66
   17   2.137943   172.28.0.2 → 172.28.0.1   DNS 95 Standard query 0x59eb A bank.example OPT
   18   2.138478   172.28.0.1 → 172.28.0.2   DNS 88 Standard query response 0x59eb A bank.example A 192.0.2.66
   19   2.157474   172.28.0.2 → 172.28.0.1   DNS 99 Standard query 0x3c67 A www.bank.example OPT
   20   2.158173   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0x3c67 A www.bank.example A 192.0.2.66
   21   2.174587   172.28.0.2 → 172.28.0.1   DNS 101 Standard query 0xd170 A login.bank.example OPT
   22   2.175195   172.28.0.1 → 172.28.0.2   DNS 94 Standard query response 0xd170 A login.bank.example A 192.0.2.66
   23   2.195848   172.28.0.2 → 172.28.0.1   DNS 76 Standard query 0xa6f8 A www.bank.example
   24   2.196453   172.28.0.1 → 172.28.0.2   DNS 92 Standard query response 0xa6f8 A www.bank.example A 192.0.2.66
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
  participant D as victim (dnschef)
  C->>D: 12 A queries for bank names
  D-->>C: 192.0.2.66, AA=1, TTL 0
```

### References

- [T1565.002 Transmitted Data Manipulation](https://attack.mitre.org/techniques/T1565/002/)
- [dnschef.py](https://github.com/iphelix/dnschef/blob/master/dnschef.py)
- [dnslib RR (ttl=0 default)](https://github.com/paulc/dnslib/blob/master/dnslib/dns.py)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.resp.ttl == 0 && dns.a == 192.0.2.66", "min": 12, "claim": "dnschef cooked answers: AA set, TTL 0 (dnslib RR default), fake IP"},
  {"filter": "dns.flags.response == 1 && dns.count.add_rr == 0", "min": 12, "claim": "no additional records even for EDNS queries"},
  {"filter": "dns", "min": 1, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 24 frames (1..10000)
- PASS 'dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.resp.ttl == 0 && dns.a == 192.0.2.66' matches 12 frame(s), expected 12..∞ [claim: dnschef cooked answers: AA set, TTL 0 (dnslib RR default), fake IP]
- PASS 'dns.flags.response == 1 && dns.count.add_rr == 0' matches 12 frame(s), expected 12..∞ [claim: no additional records even for EDNS queries]
- PASS 'dns' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — real dnschef and dnsmasq answering real dig queries
- **Server/client:** dnschef a395411 with dnslib 0.9.25 and dnsmasq 2.89 (Debian 12) on python:3.12-slim@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159; dig (bind9-dnsutils, Debian 12) on debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 53` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `sh /lab/gen.sh victim attack` |
| victim | built from `victim-image/Dockerfile` | `sh /lab/victim.sh attack` |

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

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42744
;; flags: qr aa rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;www.bank.example.		IN	A

;; ANSWER SECTION:
www.bank.example.	0	IN	A	192.0.2.66

;; Query time: 1 msec
;; SERVER: 172.28.0.1#53(172.28.0.1) (UDP)
;; WHEN: Sat Dec 05 20:50:38 UTC 2026
;; MSG SIZE  rcvd: 50
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`mmt-g2-351-dnschef`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
