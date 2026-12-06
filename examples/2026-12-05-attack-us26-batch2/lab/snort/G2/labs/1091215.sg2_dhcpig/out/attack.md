# attack.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:01:39Z; regenerate with: cyberlab doc <lab> attack.pcap -->

Dhcpig exhaust: DISCOVERs from spoofed DE:AD:xx MACs (2.7.3 stops early: its starvation check reports not attained in this lab); rule 1091215 fires.

| | |
|---|---|
| Mission | DHCP pool starvation with DHCPig (attack) vs three ordinary DHCP clients (benign) against a dnsmasq DHCP server, for a Snort 3 rule |
| Standards | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) |
| Lab | `1091215.sg2_dhcpig` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:01:38Z |
| Frames | 1066 (ether, pcap) |
| Duration | 9.870648 seconds (first packet 2026-12-05 21:01:23.777504 UTC) |
| Size | 72400 bytes |
| SHA-256 | `48709c3eac16ef70a700cc0416d329fb5e1f6d634de26369e010eb899f2d32c1` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.29.0.127`** attacks **Victim `172.29.0.1`** (lab service `victim`, `snortg2/kali-tools:20261205`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 5 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.29.0.127"]
    n1["Victim<br/>172.29.0.1<br/>service victim<br/>snortg2/kali-tools:20261205"]
    n2["Other (unspecified (no address yet))<br/>0.0.0.0"]
    n3["Other (broadcast)<br/>ff:ff:ff:ff:ff:ff"]
    n4["Other (broadcast)<br/>255.255.255.255"]
    n5["Other (no lab container had it: spoofed or outside the lab)<br/>172.29.0.135"]
    others["1 other address(es)"]
  end
  n2 -- "1027 frames" --> n3
  n2 -- "16 frames" --> n4
  n1 -- "16 frames" --> n4
  n1 -- "2 frames" --> n3
  n0 -- "2 frames" --> n1
  n1 -- "1 frame" --> n2
  n5 -- "1 frame" --> n1
  others -- "1 frame" --> n1
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.29.0.127` | `ae:da:83:29:9c:e5` | — | 2 | 0 | inferred from the trace |
| Victim | `172.29.0.1` | `72:14:b7:fb:fc:58` | `victim` (`snortg2/kali-tools:20261205`) | 19 | 4 | Docker, while the lab ran |
| Other (unspecified (no address yet)) | `0.0.0.0` | `ae:da:83:29:9c:e5` | — | 1043 | 1 | the address itself |
| Other (broadcast) | `ff:ff:ff:ff:ff:ff` | — | — | 0 | 1029 | the address itself |
| Other (broadcast) | `255.255.255.255` | — | — | 0 | 32 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `172.29.0.135` | `02:63:ba:5c:3f:97` | — | 1 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `172.29.0.110` | `02:60:25:b2:04:6b` | — | 1 | 0 | Docker, while the lab ran |

_One address was not recorded and is taken as the main peer of the other. A `Roles:` line at the top of this trace's section in `mechanism.md` names it for certain._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1557.003](https://attack.mitre.org/techniques/T1557/003/) | Adversary-in-the-Middle: DHCP Spoofing (attack.mitre.org/techniques/T1557/003/, fetched 2026-12-05) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** ATT&CK T1557.003 (exhaust the legitimate server, then answer as a rogue server) + DHCPig README → dhcpig 2.7.3 exhaust against a 40-address dnsmasq pool

## What it contains

- **Protocol:** DHCPv4 over UDP 67/68 (broadcast)
- **Made for:** snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign, snort.sh probe
- **Mission scope:** DHCP starvation / rogue-DHCP preparation (T1557.003); dnsmasq DHCP server
- **Requested:** 2026-12-05: snort-G2 batch-2 writer request → attack.pcap, benign.pcap

### Exchange

30 of 1066 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Victim<br/>172.29.0.1
  participant p1 as Other (broadcast)<br/>ff#58;ff#58;ff#58;ff#58;ff#58;ff
  participant p2 as Other (unspecified (no address yet))<br/>0.0.0.0
  p0-->>p1: [1] 0.000 s ARP ARP Announcement for 172.29.0.1
  p2->>p1: [2] 0.732 s ARP ARP Announcement for 172.29.0.2
  p0-->>p1: [3] 1.000 s ARP ARP Announcement for 172.29.0.1
  p2->>p1: [4] 1.733 s ARP ARP Announcement for 172.29.0.2
  p2->>p1: [5] 2.733 s ARP ARP Announcement for 172.29.0.2
  p2->>p1: [6] 5.240 s ARP Who has 172.29.0.1? Tell 172.29.0.2
  p0-->>p2: [7] 5.240 s ARP 172.29.0.1 is at 72:14:b7:fb:fc:58
  p2->>p1: [8] 5.241 s ARP ARP Announcement for 172.29.0.2
  p2->>p1: [9] 5.241 s ARP Who has 172.29.0.3? Tell 172.29.0.2
  p2->>p1: [10] 5.242 s ARP Who has 172.29.0.4? Tell 172.29.0.2
  p2->>p1: [11] 5.242 s ARP Who has 172.29.0.5? Tell 172.29.0.2
  p2->>p1: [12] 5.242 s ARP Who has 172.29.0.6? Tell 172.29.0.2
  p2->>p1: [13] 5.242 s ARP Who has 172.29.0.7? Tell 172.29.0.2
  p2->>p1: [14] 5.242 s ARP Who has 172.29.0.8? Tell 172.29.0.2
  p2->>p1: [15] 5.243 s ARP Who has 172.29.0.9? Tell 172.29.0.2
  p2->>p1: [16] 5.243 s ARP Who has 172.29.0.10? Tell 172.29.0.2
  p2->>p1: [17] 5.244 s ARP Who has 172.29.0.11? Tell 172.29.0.2
  p2->>p1: [18] 5.244 s ARP Who has 172.29.0.12? Tell 172.29.0.2
  p2->>p1: [19] 5.244 s ARP Who has 172.29.0.13? Tell 172.29.0.2
  p2->>p1: [20] 5.245 s ARP Who has 172.29.0.14? Tell 172.29.0.2
  p2->>p1: [21] 5.245 s ARP Who has 172.29.0.15? Tell 172.29.0.2
  p2->>p1: [22] 5.245 s ARP Who has 172.29.0.16? Tell 172.29.0.2
  p2->>p1: [23] 5.245 s ARP Who has 172.29.0.17? Tell 172.29.0.2
  p2->>p1: [24] 5.246 s ARP Who has 172.29.0.18? Tell 172.29.0.2
  p2->>p1: [25] 5.246 s ARP Who has 172.29.0.19? Tell 172.29.0.2
  p2->>p1: [26] 5.246 s ARP Who has 172.29.0.20? Tell 172.29.0.2
  p2->>p1: [27] 5.246 s ARP Who has 172.29.0.21? Tell 172.29.0.2
  p2->>p1: [28] 5.247 s ARP Who has 172.29.0.22? Tell 172.29.0.2
  p2->>p1: [29] 5.247 s ARP Who has 172.29.0.23? Tell 172.29.0.2
  p2->>p1: [30] 5.247 s ARP Who has 172.29.0.24? Tell 172.29.0.2
  Note over p0,p1: 1036 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5", "8", "8.5", "9", "9.5"]
  y-axis "frames"
  bar [1, 2, 0, 1, 0, 1, 0, 0, 0, 0, 1011, 14, 0, 0, 0, 26, 0, 0, 0, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "ARP" : 1030
  "DHCP" : 36
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:1066 bytes:55320
  arp                                    frames:1030 bytes:43260
  ip                                     frames:36 bytes:12060
    udp                                  frames:36 bytes:12060
      dhcp                               frames:36 bytes:12060
```

IPv4 conversations (5, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
0.0.0.0              <-> 255.255.255.255            0 0 bytes        16 5384 bytes      16 5384 bytes     7.527695000         2.3248
172.29.0.1           <-> 255.255.255.255            0 0 bytes        16 5472 bytes      16 5472 bytes     7.527864000         2.3271
172.29.0.127         <-> 172.29.0.1                 0 0 bytes         2 602 bytes       2 602 bytes     7.569647000         2.2409
172.29.0.135         <-> 172.29.0.1                 0 0 bytes         1 301 bytes       1 301 bytes     7.619526000         0.0000
172.29.0.110         <-> 172.29.0.1                 0 0 bytes         1 301 bytes       1 301 bytes     9.870648000         0.0000
```

Packets (first 40 of 1066) (`tshark -n -r attack.pcap`):

```text
    1   0.000000 72:14:b7:fb:fc:58 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.1
    2   0.732434 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.2
    3   0.999729 72:14:b7:fb:fc:58 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.1
    4   1.732979 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.2
    5   2.733365 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.2
    6   5.240092 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.1? Tell 172.29.0.2
    7   5.240125 72:14:b7:fb:fc:58 → ae:da:83:29:9c:e5 ARP 42 172.29.0.1 is at 72:14:b7:fb:fc:58
    8   5.240794 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 ARP Announcement for 172.29.0.2
    9   5.241310 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.3? Tell 172.29.0.2
   10   5.241540 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.4? Tell 172.29.0.2
   11   5.241730 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.5? Tell 172.29.0.2
   12   5.241856 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.6? Tell 172.29.0.2
   13   5.242043 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.7? Tell 172.29.0.2
   14   5.242419 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.8? Tell 172.29.0.2
   15   5.242711 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.9? Tell 172.29.0.2
   16   5.243010 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.10? Tell 172.29.0.2
   17   5.243729 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.11? Tell 172.29.0.2
   18   5.244012 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.12? Tell 172.29.0.2
   19   5.244285 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.13? Tell 172.29.0.2
   20   5.244578 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.14? Tell 172.29.0.2
   21   5.244845 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.15? Tell 172.29.0.2
   22   5.245123 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.16? Tell 172.29.0.2
   23   5.245380 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.17? Tell 172.29.0.2
   24   5.245637 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.18? Tell 172.29.0.2
   25   5.245882 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.19? Tell 172.29.0.2
   26   5.246064 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.20? Tell 172.29.0.2
   27   5.246324 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.21? Tell 172.29.0.2
   28   5.246504 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.22? Tell 172.29.0.2
   29   5.246675 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.23? Tell 172.29.0.2
   30   5.246836 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.24? Tell 172.29.0.2
   31   5.246996 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.25? Tell 172.29.0.2
   32   5.247115 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.26? Tell 172.29.0.2
   33   5.247282 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.27? Tell 172.29.0.2
   34   5.247444 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.28? Tell 172.29.0.2
   35   5.247602 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.29? Tell 172.29.0.2
   36   5.247762 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.30? Tell 172.29.0.2
   37   5.247918 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.31? Tell 172.29.0.2
   38   5.248035 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.32? Tell 172.29.0.2
   39   5.248199 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.33? Tell 172.29.0.2
   40   5.248362 ae:da:83:29:9c:e5 → ff:ff:ff:ff:ff:ff ARP 42 Who has 172.29.0.34? Tell 172.29.0.2
… 1026 more
```

</details>

## Mechanism: DHCP starvation with DHCPig (T1557.003)

**Who is who:** `generator` = attacker running DHCPig 2.7.3 (Kali) on the LAN, `victim` = the legitimate DHCP server (dnsmasq, pool .100-.139). Addresses: see each `out/<trace>.md`.

```mermaid
sequenceDiagram
  participant P as DHCPig (spoofed MACs)
  participant D as dnsmasq DHCP :67
  loop until the pool is empty
    P->>D: DHCPDISCOVER (new random chaddr, broadcast)
    D-->>P: DHCPOFFER
    P->>D: DHCPREQUEST
    D-->>P: DHCPACK
  end
  Note over P,D: legitimate clients now get no lease; a rogue server can answer them
```

### In this trace

```mermaid
sequenceDiagram
  participant P as dhcpig exhaust
  participant D as dnsmasq
  P->>D: DISCOVER burst, then REQUESTs
  D-->>P: OFFER/ACK until exhausted
```

### References

- [MITRE ATT&CK T1557.003](https://attack.mitre.org/techniques/T1557/003/)
- [DHCPig](https://github.com/kamorin/DHCPig)
- [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "dhcp.option.dhcp == 1", "min": 8, "claim": "DHCPDISCOVERs from spoofed client MACs (dhcpig 2.7.3 sends them in batches and stops when its starvation check fails)"},
  {"filter": "dhcp.option.dhcp == 1 && dhcp.hw.mac_addr[0:2] == de:ad", "min": 5, "claim": "spoofed chaddr carries the DE:AD: prefix inherited from the original pig.py"},
  {"filter": "dhcp.option.dhcp == 2", "min": 5, "claim": "the server offers addresses to the fake clients"},
  {"filter": "dhcp", "min": 20, "endpoints": 2}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 1066 frames (1..100000)
- PASS 'dhcp.option.dhcp == 1' matches 12 frame(s), expected 8..∞ [claim: DHCPDISCOVERs from spoofed client MACs (dhcpig 2.7.3 sends them in batches and stops when its starvation check fails)]
- PASS 'dhcp.option.dhcp == 1 && dhcp.hw.mac_addr[0:2] == de:ad' matches 8 frame(s), expected 5..∞ [claim: spoofed chaddr carries the DE:AD: prefix inherited from the original pig.py]
- PASS 'dhcp.option.dhcp == 2' matches 12 frame(s), expected 5..∞ [claim: the server offers addresses to the fake clients]
- PASS 'dhcp' matches 36 frame(s), expected 20..∞; 5 distinct source(s), expected >= 2

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 6 checks, PASS"]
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
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap udp port 67 or udp port 68 or arp` (network of `service:victim`) |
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
| [`docker-compose.yml`](../docker-compose.yml) | `bd5e7a0a18f23ae1…` | same |
| [`gen.sh`](../gen.sh) | `75d7f2df1520b391…` | same |
| [`victim.sh`](../victim.sh) | `a34ea9e98658d3b6…` | same |

Generator output (last 9 lines of [`attack.generator.log`](attack.generator.log)):

```text
victim=172.29.0.1 mode=attack
WARNING: No route found for IPv4 destination 0.0.0.0 (no default route?)
;....N........!....[==] What this run did, step by step  (RUN_SUMMARY)
[==] 1 host(s) were on this segment, and what happened to each  (NEIGHBORS_OBSERVED)
[==] A new client could still obtain an address after the run  (DHCP_STARVATION_NOT_ATTAINED)

.NN[--] done: leases=0 servers=1 naks=0 releases=0 arp_conflicts=0
[==] verdict: PASS — A new client could still obtain an address after the run
[==] 3 finding(s); see the report for full evidence
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`1091215.sg2_dhcpig`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
