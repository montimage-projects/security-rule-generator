# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:26:53Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | DNS reflection/amplification lab captures for Suricata detection |
| Standards | [T1498.002](https://attack.mitre.org/techniques/T1498/002/), [CWE-406](https://cwe.mitre.org/data/definitions/406.html), [CAPEC-486](https://capec.mitre.org/data/definitions/486.html) |
| Lab | `dns_reflection` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:26:52Z |
| Frames | 12 (ether, pcap) |
| Duration | 6.069069 seconds (first packet 2026-12-05 21:26:31.199735 UTC) |
| Size | 1188 bytes |
| SHA-256 | `c3f2fb5dfc5d48fabcbe2f0caba8049a63d1e941e58e78220b3de5a3bc409047` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `192.0.2.3`** (lab service `generator`, `g1suri-dosgen:test`); **Lab host `reflector` `192.0.2.2`** (lab service `reflector`, `g1suri-dnsmasq:test`). The capture ran in the reflector's network namespace: the trace shows the traffic as the reflector saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>192.0.2.3<br/>service generator<br/>g1suri-dosgen:test"]
    n1["Lab host #96;reflector#96;<br/>192.0.2.2<br/>service reflector<br/>g1suri-dnsmasq:test"]
  end
  n0 -- "6 frames" --> n1
  n1 -- "6 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service reflector"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `192.0.2.3` | `56:f6:29:97:87:a0` | `generator` (`g1suri-dosgen:test`) | 6 | 6 | Docker, while the lab ran |
| Lab host `reflector` | `192.0.2.2` | `ca:82:89:7c:67:7a` | `reflector` (`g1suri-dnsmasq:test`) | 6 | 6 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). `192.0.2.2` (`reflector`), `192.0.2.3` (`generator`), `192.0.2.4` (`victim`) are pinned in `docker-compose.yml` on a fake-WAN TEST-NET subnet, so every run uses the same address; Docker assigns any other address on each run._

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

12 of 12 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>192.0.2.3
  participant p1 as Lab host #96;reflector#96;<br/>192.0.2.2
  p0->>p1: [1] 0.000 s DNS Standard query 0x0000 A example1.test
  p1->>p0: [2] 0.000 s DNS Standard query response 0x0000 A example1.test A 192.…
  p0->>p1: [3] 1.221 s DNS Standard query 0x0000 A example2.test
  p1->>p0: [4] 1.221 s DNS Standard query response 0x0000 A example2.test A 192.…
  p0->>p1: [5] 2.431 s DNS Standard query 0x0000 A example3.test
  p1->>p0: [6] 2.431 s DNS Standard query response 0x0000 A example3.test A 192.…
  p0->>p1: [7] 3.653 s DNS Standard query 0x0000 A example4.test
  p1->>p0: [8] 3.653 s DNS Standard query response 0x0000 A example4.test A 192.…
  p0->>p1: [9] 4.869 s DNS Standard query 0x0000 A example5.test
  p1->>p0: [10] 4.869 s DNS Standard query response 0x0000 A example5.test A 192…
  p0->>p1: [11] 6.069 s DNS Standard query 0x0000 A example6.test
  p1->>p0: [12] 6.069 s DNS Standard query response 0x0000 A example6.test A 192…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [2, 0, 2, 0, 2, 0, 0, 2, 0, 2, 0, 0, 2]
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
eth                                      frames:12 bytes:972
  ip                                     frames:12 bytes:972
    udp                                  frames:12 bytes:972
      dns                                frames:12 bytes:972
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
192.0.2.3            <-> 192.0.2.2                  6 534 bytes       6 438 bytes      12 972 bytes     0.000000000         6.0691
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example1.test
    2   0.000122    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example1.test A 192.0.2.9
    3   1.221240    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example2.test
    4   1.221403    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example2.test A 192.0.2.9
    5   2.431184    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example3.test
    6   2.431323    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example3.test A 192.0.2.9
    7   3.653134    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example4.test
    8   3.653371    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example4.test A 192.0.2.9
    9   4.869059    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example5.test
   10   4.869187    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example5.test A 192.0.2.9
   11   6.068938    192.0.2.3 → 192.0.2.2    DNS 73 Standard query 0x0000 A example6.test
   12   6.069069    192.0.2.2 → 192.0.2.3    DNS 89 Standard query response 0x0000 A example6.test A 192.0.2.9
```

</details>

## Mechanism: DNS reflection/amplification lab

198.51.100.3 (dnsdrdos) sends DNS queries with a spoofed source address = 198.51.100.4 (victim) to the resolver 198.51.100.2 (dnsmasq). The resolver answers to the spoofed victim, reflecting a response flood. Capture in the reflector netns (udp 53).

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1498.002 (attack.mitre.org), fetched this run.
- dnsdrdos (Seabreg/dnsdrdos).

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dns.flags.response==0 && udp.dstport==53", "min": 1, "claim": "a few ordinary DNS queries"},
  {"filter": "dns.flags.response==1 && ip.dst==192.0.2.4", "max": 0, "claim": "no reflected responses at the victim in benign"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 12 frames (1..40000)
- PASS 'dns.flags.response==0 && udp.dstport==53' matches 6 frame(s), expected 1..∞ [claim: a few ordinary DNS queries]
- PASS 'dns.flags.response==1 && ip.dst==192.0.2.4' matches 0 frame(s), expected 0..0 [claim: no reflected responses at the victim in benign]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the reflector's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real dnsdrdos raw packets + real dnsmasq resolver.
- **Server/client:** g1suri-dnsmasq (dnsmasq 2.90) reflector; python victim sink; g1suri-dosgen generator (dnsdrdos).
- **Stand-ins:** 198.51.100.2 resolver, 198.51.100.3 attacker, 198.51.100.4 spoofed victim.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=120`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 53` (network of `service:reflector`) |
| generator | `g1suri-dosgen:test` | `bash /lab/dns_driver.sh benign` |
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

Generator output (last 1 lines of [`benign.generator.log`](benign.generator.log)):

```text
dns_driver benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dns_reflection`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
