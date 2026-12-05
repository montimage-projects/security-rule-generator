# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:20:46Z; regenerate with: cyberlab doc <lab> benign.pcap -->

_No `Traces:` line for this trace in mission.md: add one to describe what it must show._

| | |
|---|---|
| Mission | DHCP starvation lab captures for Suricata detection |
| Standards | [T1499.002](https://attack.mitre.org/techniques/T1499/002/), [CWE-400](https://cwe.mitre.org/data/definitions/400.html), [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) |
| Lab | `dhcp_starvation` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:20:45Z |
| Frames | 1 (ether, pcap) |
| Duration | 0.000000 seconds (first packet 2026-12-05 21:20:41.535853 UTC) |
| Size | 336 bytes |
| SHA-256 | `d43da725a36ba334fa5b26fe1db8a5bc6fb4d7569a9e0d1f3b03ab9756beff54` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

No host role could be told from the trace. The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 2 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n1["Other (broadcast)<br/>255.255.255.255"]
  end
  n0 -- "1 frame" --> n1
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Other (unspecified (no address yet)) | `0.0.0.0` | `c2:20:e2:e1:8b:a4` | — | 1 | 0 | the address itself |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 1 | the address itself |

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Service Exhaustion Flood (chosen by description) |
| Weakness (CWE) | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) | — |
| Attack pattern (CAPEC) | [CAPEC-125](https://capec.mitre.org/data/definitions/125.html) | . |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** a scapy DISCOVER flood with random source MACs (220 DISCOVERs ~30/s), a source-faithful emulator of DHCPig/yersinia wire behaviour; dnsmasq 2.90 present as the target server. Benign: one ordinary DISCOVER.

## What it contains

- **Protocol:** DHCPv4 over UDP 67/68 (BOOTP).
- **Made for:** security-rule-generator Suricata rules; test_rule.sh + suricata.sh probe dhcp.
- **Mission scope:** DHCPig (pig.py, kamorin legacy-final) DHCP DISCOVER flood with random client MACs against a dnsmasq DHCP server on a TEST-NET /27; T1499.002 DHCP starvation.

### Exchange

1 of 1 frames, in order, from `tshark -n`: dashed arrows are sent by the responder, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Other (unspecified (no address yet))<br/>0.0.0.0
  participant p1 as Other (broadcast)<br/>255.255.255.255
  p0->>p1: [1] 0.000 s DHCP DHCP Discover - Transaction ID 0x56e6c0d7
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DHCP" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1 bytes:296
  ip                                     frames:1 bytes:296
    udp                                  frames:1 bytes:296
      dhcp                               frames:1 bytes:296
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes         1 296 bytes       1 296 bytes     0.000000000         0.0000
```

Packets (`tshark -n -r benign.pcap`):

```text
    1   0.000000      0.0.0.0 → 255.255.255.255 DHCP 296 DHCP Discover - Transaction ID 0x56e6c0d7
```

</details>

## Mechanism: DHCP starvation lab

198.51.100.3 (DHCPig) floods DHCP DISCOVERs with random chaddr to the dnsmasq DHCP server 198.51.100.2, exhausting the lease pool. Capture in victim netns (udp 67/68). Benign: one normal DISCOVER/OFFER/REQUEST exchange.

### In this trace

_`mechanism.md` has no `## benign.pcap` section: the text above may describe another trace or the template this lab came from. Add the section, then run `cyberlab doc <lab>`._

### References

- ATT&CK T1499.002 (attack.mitre.org), fetched this run.
- DHCPig kamorin/DHCPig (pig.py), yersinia dhcp.c.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.type == 1", "min": 1, "max": 3, "claim": "a single ordinary DHCP DISCOVER (benign)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1 frames (1..40000)
- PASS 'dhcp.type == 1' matches 1 frame(s), expected 1..3 [claim: a single ordinary DHCP DISCOVER (benign)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode benign"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/benign.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 3 checks, PASS"]
  s6["out/benign.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab - real pig.py scapy framing + real dnsmasq.
- **Server/client:** g1suri-dnsmasq (dnsmasq 2.90) DHCP server; g1suri-dosgen generator (python3-scapy 2.5.0 DISCOVER flood).
- **Stand-ins:** 198.51.100.2 server, 198.51.100.3 attacker.
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=400`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp port 67 or udp port 68` (network of `service:victim`) |
| generator | `g1suri-dosgen:test` | `bash /lab/dhcp_driver.sh benign` |
| victim | `g1suri-dnsmasq:test` | `dnsmasq -k -d --interface=eth0 --bind-interfaces --port=0 --no-resolv --dhcp-authoritative --dhcp-range=203.0.113.100,203.0.113.120,2m` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g1suri-dnsmasq:test` | `sha256:6777b7e7989d` | — | linux/arm64 |
| `g1suri-dosgen:test` | `sha256:981c0f2a0db8` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_client.py`](../benign_client.py) | `d63ce6aedf79c1c8…` | same |
| [`dhcp_driver.sh`](../dhcp_driver.sh) | `6f11ce85cd08ef90…` | same |
| [`dhcp_flood.py`](../dhcp_flood.py) | `7ffb6cf0633f4c1b…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `a841c815db58ee1d…` | same |

Generator output (last 3 lines of [`benign.generator.log`](benign.generator.log)):

```text
ifaces=['lo', 'tunl0', 'eth0'] using=eth0
dhcp_flood mode=benign sent=1 src=c2:20:e2:e1:8b:a4
dhcp_driver benign done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`dhcp_starvation`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
