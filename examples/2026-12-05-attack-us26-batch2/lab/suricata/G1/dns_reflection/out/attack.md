# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:26:24Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Query flood + reflected responses at the victim; benign.pcap - ordinary lookups.

| | |
|---|---|
| Mission | DNS reflection/amplification lab captures for Suricata detection |
| Standards | [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [CWE-406](https://cwe.mitre.org/data/definitions/406.html), [CAPEC-486](https://capec.mitre.org/data/definitions/486.html) |
| Lab | `dns_reflection` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:26:23Z |
| Frames | 781 (ether, pcap) |
| Duration | 0.009166 seconds (first packet 2026-12-05 21:26:09.446274 UTC) |
| Size | 71362 bytes |
| SHA-256 | `f5fe2a91cfcdc30ebf8b39fe3342549c6edb6f9a29e8fcfb7c2509f0980e6110` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Victim `192.0.2.4`** (lab service `victim`, `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159`); **Lab host `reflector` `192.0.2.2`** (lab service `reflector`, `g1suri-dnsmasq:test`). The capture ran in the reflector's network namespace: the trace shows the traffic as the reflector saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Victim<br/>192.0.2.4<br/>service victim<br/>python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159"]
    n1["Lab host #96;reflector#96;<br/>192.0.2.2<br/>service reflector<br/>g1suri-dnsmasq:test"]
  end
  n0 -- "400 frames" --> n1
  n1 -- "381 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service reflector"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Victim | `192.0.2.4` | `1a:6d:63:37:21:96` | `victim` (`python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159`) | 400 | 381 | Docker, while the lab ran |
| Lab host `reflector` | `192.0.2.2` | `d6:90:71:06:16:1e` | `reflector` (`g1suri-dnsmasq:test`) | 381 | 400 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `192.0.2.2` (`reflector`), `192.0.2.3` (`generator`), `192.0.2.4` (`victim`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1498.002](https://attack.mitre.org/techniques/T1498/002/) | Reflection Amplification (chosen by description) |
| Weakness (CWE) | [CWE-406](https://cwe.mitre.org/data/definitions/406.html) | — |
| Attack pattern (CAPEC) | [CAPEC-486](https://capec.mitre.org/data/definitions/486.html) | . |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** dnsdrdos (Seabreg, pinned) spoofs the victim as source, sends ~400 A queries for google.com to the resolver; dnsmasq 2.90 answers to the spoofed victim. Spoofing confined to the lab /27. Benign: ordinary lookups from a real client.

## What it contains

- **Protocol:** DNS over UDP 53 (cleartext).
- **Made for:** security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe dns.
- **Mission scope:** dnsdrdos spoofed-source DNS query flood against a dnsmasq resolver that reflects responses at a victim, on a TEST-NET /27; T1498.002 Reflection Amplification.

### Exchange

30 of 781 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Victim<br/>192.0.2.4
  participant p1 as Lab host #96;reflector#96;<br/>192.0.2.2
  p0-->>p1: [1] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [2] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [3] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [4] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [5] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [6] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [7] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [8] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [9] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [10] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [11] 0.000 s DNS Standard query 0x0009 A google
  p1->>p0: [12] 0.000 s DNS Standard query response 0x0009 A google A 192.0.2.9
  p0-->>p1: [13] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [14] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [15] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [16] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [17] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [18] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [19] 0.000 s DNS Standard query 0x0009 A google
  p1->>p0: [20] 0.000 s DNS Standard query response 0x0009 A google A 192.0.2.9
  p0-->>p1: [21] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [22] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [23] 0.000 s DNS Standard query 0x0009 A google
  p1->>p0: [24] 0.000 s DNS Standard query response 0x0009 A google A 192.0.2.9
  p0-->>p1: [25] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [26] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [27] 0.000 s DNS Standard query 0x0009 A google
  p1->>p0: [28] 0.000 s DNS Standard query response 0x0009 A google A 192.0.2.9
  p0-->>p1: [29] 0.000 s DNS Standard query 0x0009 A google
  p0-->>p1: [30] 0.000 s DNS Standard query 0x0009 A google
  Note over p0,p1: 751 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009"]
  y-axis "frames"
  bar [107, 126, 129, 127, 112, 43, 44, 43, 42, 8]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 781
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:781 bytes:58842
  ip                                     frames:781 bytes:58842
    udp                                  frames:781 bytes:58842
      dns                                frames:781 bytes:58842
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.4            <-> 192.0.2.2                381 31 kB         400 27 kB         781 58 kB         0.000000000         0.0092
```

Packets (first 40 of 781) (`tshark -n -r attack.pcap`):

```text
    1   0.000000    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    2   0.000053    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    3   0.000073    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    4   0.000088    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    5   0.000101    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    6   0.000114    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    7   0.000127    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    8   0.000139    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
    9   0.000151    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   10   0.000163    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   11   0.000175    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   12   0.000182    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   13   0.000188    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   14   0.000199    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   15   0.000211    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   16   0.000223    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   17   0.000236    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   18   0.000249    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   19   0.000275    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   20   0.000281    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   21   0.000291    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   22   0.000304    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   23   0.000316    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   24   0.000327    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   25   0.000328    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   26   0.000339    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   27   0.000350    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   28   0.000360    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   29   0.000362    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   30   0.000374    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   31   0.000385    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   32   0.000389    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   33   0.000396    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   34   0.000408    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   35   0.000418    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   36   0.000419    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   37   0.000430    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   38   0.000442    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
   39   0.000448    192.0.2.2 → 192.0.2.4    DNS 82 Standard query response 0x0009 A google A 192.0.2.9
   40   0.000455    192.0.2.4 → 192.0.2.2    DNS 69 Standard query 0x0009 A google
… 741 more
```

</details>

## Mechanism: DNS reflection/amplification lab

198.51.100.3 (dnsdrdos) sends DNS queries with a spoofed source address = 198.51.100.4 (victim) to the resolver 198.51.100.2 (dnsmasq). The resolver answers to the spoofed victim, reflecting a response flood. Capture in the reflector netns (udp 53).

### In this trace

_`mechanism.md` has no `## attack.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.002 (attack.mitre.org), fetched this run.
- dnsdrdos (Seabreg/dnsdrdos).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response==0 && udp.dstport==53 && ip.src==192.0.2.4", "min": 200, "claim": "a spoofed-source DNS query flood (src = victim) to the resolver"},
  {"filter": "dns.flags.response==1 && ip.dst==192.0.2.4", "min": 200, "claim": "DNS responses reflected at the victim (>=200)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 781 frames (1..40000)
- PASS 'dns.flags.response==0 && udp.dstport==53 && ip.src==192.0.2.4' matches 400 frame(s), expected 200..∞ [claim: a spoofed-source DNS query flood (src = victim) to the resolver]
- PASS 'dns.flags.response==1 && ip.dst==192.0.2.4' matches 381 frame(s), expected 200..∞ [claim: DNS responses reflected at the victim (>=200)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the reflector's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real dnsdrdos raw packets + real dnsmasq resolver.
- **Server/client:** g1suri-dnsmasq (dnsmasq 2.90) reflector; python victim sink; g1suri-dosgen generator (dnsdrdos).
- **Stand-ins:** 198.51.100.2 resolver, 198.51.100.3 attacker, 198.51.100.4 spoofed victim.
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 53` (network of `service:reflector`) |
| generator | `g1suri-dosgen:test` | `bash /lab/dns_driver.sh attack` |
| reflector | `g1suri-dnsmasq:test` | `dnsmasq -k -d --interface=eth0 --bind-interfaces --no-resolv --no-hosts --address=/#/192.0.2.9 --log-queries` |
| victim | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | `python /lab/sink.py` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g1suri-dnsmasq:test` | `sha256:6777b7e7989d` | — | linux/arm64 |
| `g1suri-dosgen:test` | `sha256:981c0f2a0db8` | — | linux/arm64 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`dns_driver.sh`](../dns_driver.sh) | `9e145a3386fa72c7…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `39eef6def1900569…` | same |
| [`sink.py`](../sink.py) | `fd421c2bf03a412d…` | same |

Generator output (last 5 lines of [`attack.generator.log`](attack.generator.log)):

```text
---------------------------------------    
dnsdrdos - http://www.nullsecurity.net/    
---------------------------------------

dns_driver attack done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dns_reflection`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
