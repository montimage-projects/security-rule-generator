# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:48:28Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Dnschef: 10 A answers 192.0.2.66, AA+RA set, TTL 0; rule 1091217 fires.

| | |
|---|---|
| Mission | DNS response spoofing by a dnschef resolver (attack) vs a dnsmasq resolver answering the same queries (benign), for a Snort 3 rule |
| Standards | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) |
| Lab | `1091217.sg2_dnschef` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:48:27Z |
| Frames | 20 (ether, pcap) |
| Duration | 2.811283 seconds (first packet 2026-12-05 20:48:18.334212 UTC) |
| Size | 2215 bytes |
| SHA-256 | `1f24c5ba3290c226bfdfca50f656ef15109a99057e7f294409ecf37c7ced185f` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, `snortg2/kali-tools:20261205`) attacks **Victim `172.28.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>snortg2/kali-tools:20261205"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
  end
  n0 -- "10 frames" --> n1
  n1 -- "10 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `b2:f8:7e:ca:f7:8a` | `generator` (`snortg2/kali-tools:20261205`) | 10 | 10 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `36:91:09:75:39:fa` | `victim` (`snortg2/kali-tools:20261205`) | 10 | 10 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1565.002](https://attack.mitre.org/techniques/T1565/002/) | Data Manipulation: Transmitted Data Manipulation (attack.mitre.org/techniques/T1565/002/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** dnschef README (github.com/iphelix/dnschef: --fakeip answers every A query) → dnschef 0.4 --fakeip 192.0.2.66 queried with dig (with and without EDNS)

## What it contains

- **Protocol:** DNS over UDP 53
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** spoofed DNS answers from dnschef (T1565.002 / DNS spoofing), UDP 53
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

20 of 20 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  p0->>p1: [1] 0.000 s DNS Standard query 0x5fd0 A www.examplebank.com OPT
  p1-->>p0: [2] 0.003 s DNS Standard query response 0x5fd0 A www.examplebank.com …
  p0->>p1: [3] 0.318 s DNS Standard query 0xfc4a A www.examplebank.com
  p1-->>p0: [4] 0.318 s DNS Standard query response 0xfc4a A www.examplebank.com …
  p0->>p1: [5] 0.628 s DNS Standard query 0x0dd6 A login.microsoftonline.com OPT
  p1-->>p0: [6] 0.628 s DNS Standard query response 0x0dd6 A login.microsoftonlin…
  p0->>p1: [7] 0.942 s DNS Standard query 0x1bd1 A login.microsoftonline.com
  p1-->>p0: [8] 0.942 s DNS Standard query response 0x1bd1 A login.microsoftonlin…
  p0->>p1: [9] 1.252 s DNS Standard query 0xd15b A update.microsoft.com OPT
  p1-->>p0: [10] 1.253 s DNS Standard query response 0xd15b A update.microsoft.co…
  p0->>p1: [11] 1.566 s DNS Standard query 0xfd9d A update.microsoft.com
  p1-->>p0: [12] 1.567 s DNS Standard query response 0xfd9d A update.microsoft.co…
  p0->>p1: [13] 1.876 s DNS Standard query 0xca73 A intranet.corp.example OPT
  p1-->>p0: [14] 1.877 s DNS Standard query response 0xca73 A intranet.corp.examp…
  p0->>p1: [15] 2.186 s DNS Standard query 0x1c2c A intranet.corp.example
  p1-->>p0: [16] 2.187 s DNS Standard query response 0x1c2c A intranet.corp.examp…
  p0->>p1: [17] 2.500 s DNS Standard query 0xec06 A www.google.com OPT
  p1-->>p0: [18] 2.500 s DNS Standard query response 0xec06 A www.google.com A 19…
  p0->>p1: [19] 2.811 s DNS Standard query 0x338f A www.google.com
  p1-->>p0: [20] 2.811 s DNS Standard query response 0x338f A www.google.com A 19…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8"]
  y-axis "frames"
  bar [2, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 1, 1, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 20
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:20 bytes:1871
  ip                                     frames:20 bytes:1871
    udp                                  frames:20 bytes:1871
      dns                                frames:20 bytes:1871
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                10 958 bytes      10 913 bytes      20 1871 bytes     0.000000000         2.8113
```

Packets (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.28.0.2 → 172.28.0.1   DNS 102 Standard query 0x5fd0 A www.examplebank.com OPT
    2   0.003402   172.28.0.1 → 172.28.0.2   DNS 95 Standard query response 0x5fd0 A www.examplebank.com A 192.0.2.66
    3   0.317535   172.28.0.2 → 172.28.0.1   DNS 79 Standard query 0xfc4a A www.examplebank.com
    4   0.318189   172.28.0.1 → 172.28.0.2   DNS 95 Standard query response 0xfc4a A www.examplebank.com A 192.0.2.66
    5   0.627634   172.28.0.2 → 172.28.0.1   DNS 108 Standard query 0x0dd6 A login.microsoftonline.com OPT
    6   0.628265   172.28.0.1 → 172.28.0.2   DNS 101 Standard query response 0x0dd6 A login.microsoftonline.com A 192.0.2.66
    7   0.941514   172.28.0.2 → 172.28.0.1   DNS 85 Standard query 0x1bd1 A login.microsoftonline.com
    8   0.942092   172.28.0.1 → 172.28.0.2   DNS 101 Standard query response 0x1bd1 A login.microsoftonline.com A 192.0.2.66
    9   1.252327   172.28.0.2 → 172.28.0.1   DNS 103 Standard query 0xd15b A update.microsoft.com OPT
   10   1.252982   172.28.0.1 → 172.28.0.2   DNS 96 Standard query response 0xd15b A update.microsoft.com A 192.0.2.66
   11   1.566070   172.28.0.2 → 172.28.0.1   DNS 80 Standard query 0xfd9d A update.microsoft.com
   12   1.566548   172.28.0.1 → 172.28.0.2   DNS 96 Standard query response 0xfd9d A update.microsoft.com A 192.0.2.66
   13   1.876295   172.28.0.2 → 172.28.0.1   DNS 104 Standard query 0xca73 A intranet.corp.example OPT
   14   1.876906   172.28.0.1 → 172.28.0.2   DNS 97 Standard query response 0xca73 A intranet.corp.example A 192.0.2.66
   15   2.186286   172.28.0.2 → 172.28.0.1   DNS 81 Standard query 0x1c2c A intranet.corp.example
   16   2.186819   172.28.0.1 → 172.28.0.2   DNS 97 Standard query response 0x1c2c A intranet.corp.example A 192.0.2.66
   17   2.499539   172.28.0.2 → 172.28.0.1   DNS 97 Standard query 0xec06 A www.google.com OPT
   18   2.500020   172.28.0.1 → 172.28.0.2   DNS 90 Standard query response 0xec06 A www.google.com A 192.0.2.66
   19   2.810796   172.28.0.2 → 172.28.0.1   DNS 74 Standard query 0x338f A www.google.com
   20   2.811283   172.28.0.1 → 172.28.0.2   DNS 90 Standard query response 0x338f A www.google.com A 192.0.2.66
```

</details>

## Mechanism: DNS answer spoofing with dnschef (T1565.002)

**Who is who:** `generator` = victim workstation's stub (dig), `victim` = the resolver it asks: dnschef 0.4 (attack) or dnsmasq (benign). 192.0.2.66 stands in for the attacker's redirect address. Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant W as workstation (dig)
  participant D as dnschef :53
  W->>D: A? www.examplebank.com
  D-->>W: A 192.0.2.66, flags QR AA RA, TTL 0, no authority/additional
```

dnschef builds each reply with dnslib: `DNSRecord(DNSHeader(id, bitmap, qr=1, aa=1, ra=1), q=d.q)` plus one `RR(qname, A, rdata)` with dnslib's default TTL 0 — an authoritative-and-recursive answer that expires immediately.

### In this trace

```mermaid
sequenceDiagram
  participant W as dig
  participant D as dnschef --fakeip 192.0.2.66
  W->>D: 10 A queries (with and without EDNS)
  D-->>W: 10 spoofed answers
```

### References

- [MITRE ATT&CK T1565.002](https://attack.mitre.org/techniques/T1565/002/)
- [dnschef source](https://github.com/iphelix/dnschef)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response == 1 && dns.a == 192.0.2.66", "min": 10, "claim": "every A answer is the spoofed address"},
  {"filter": "dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.flags.recavail == 1", "min": 10, "claim": "dnschef sets AA and RA (DNSHeader(qr=1, aa=1, ra=1))"},
  {"filter": "dns", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 20 frames (1..2000)
- PASS 'dns.flags.response == 1 && dns.a == 192.0.2.66' matches 10 frame(s), expected 10..∞ [claim: every A answer is the spoofed address]
- PASS 'dns.flags.response == 1 && dns.flags.authoritative == 1 && dns.flags.recavail == 1' matches 10 frame(s), expected 10..∞ [claim: dnschef sets AA and RA (DNSHeader(qr=1, aa=1, ra=1))]
- PASS 'dns' matches 20 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2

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

- **Generator:** lab — the real tool runs in a lab container (real stack timing and framing)
- **Server/client:** snortg2/kali-tools:20261205 (Kali rolling @sha256:84f3e265…, packages pinned in ../../img/Dockerfile) for victim and generator
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 53 or icmp` (network of `service:victim`) |
| generator | `snortg2/kali-tools:20261205` | `bash /lab/gen.sh victim attack` |
| victim | `snortg2/kali-tools:20261205` | `bash /lab/victim.sh attack` |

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
| [`docker-compose.yml`](../docker-compose.yml) | `daea4fcd4afb5086…` | same |
| [`gen.sh`](../gen.sh) | `a8b6f38e7c2fce02…` | same |
| [`victim.sh`](../victim.sh) | `d5e413b86618a97e…` | same |

Generator output (last 15 lines of [`attack.generator.log`](attack.generator.log)):

```text
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 13199
;; flags: qr aa rd ra ad; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;www.google.com.			IN	A

;; ANSWER SECTION:
www.google.com.		0	IN	A	192.0.2.66

;; Query time: 1 msec
;; SERVER: 172.28.0.1#53(172.28.0.1) (UDP)
;; WHEN: Sat Dec 05 20:48:21 UTC 2026
;; MSG SIZE  rcvd: 48
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091217.sg2_dnschef`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
