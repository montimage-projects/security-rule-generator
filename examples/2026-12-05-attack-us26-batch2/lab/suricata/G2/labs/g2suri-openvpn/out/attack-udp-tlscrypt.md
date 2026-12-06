# attack-udp-tlscrypt.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:52Z; regenerate with: cyberlab doc <lab> attack-udp-tlscrypt.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1133](https://attack.mitre.org/techniques/T1133/) |
| Lab | `g2suri-openvpn` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:56:36Z |
| Frames | 64 (ether, pcap) |
| Duration | 19.244062 seconds (first packet 2026-12-05 20:56:14.593214 UTC) |
| Size | 15180 bytes |
| SHA-256 | `a1fe45c7c5ea748e12c85d481a0965e72254ebf33c815e9dbaec7677ce8c02fc` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Attacker `172.28.0.2`** (lab service `generator`, `g2suri/tools:1`) attacks **Victim `172.28.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Victim<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:1"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::5434:deff:feb1:1991"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::c821:d5ff:fe9b:efc8"]
  end
  n0 -- "18 frames" --> n1
  n1 -- "18 frames" --> n0
  n3 -- "14 frames" --> n2
  n4 -- "14 frames" --> n2
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.28.0.2` | `2a:c2:11:0a:50:34` | `generator` (`g2suri/tools:1`) | 18 | 18 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `ee:5e:86:dd:57:48` | `victim` (`g2suri/tools:1`) | 18 | 18 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 28 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::5434:deff:feb1:1991` | `56:34:de:b1:19:91` | — | 14 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::c821:d5ff:fe9b:efc8` | `ca:21:d5:9b:ef:c8` | — | 14 | 0 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## Standards

The public catalogue entries for what this mission reproduces (the brief's `Standards:` line), with the method the lab follows below them:

| Catalogue | ID | Name, and where the mapping comes from |
|---|---|---|
| ATT&CK technique | [T1133](https://attack.mitre.org/techniques/T1133/) | External Remote Services (attack.mitre.org/techniques/T1133/) |

The entries describe the attack of the whole mission. A benign or control trace does not show it: its description and *Mechanism* say what it shows instead.

**Method followed:** tool source and documentation fetched in this run → attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap: openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null)

## What it contains

- **Protocol:** see docker-compose capture filter (udp or tcp)
- **Made for:** suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- **Mission scope:** OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port; traces for suricata-rule-generator test_rule.sh
- **Requested:** 2026-12-05: initial traces (attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap, benign.pcap)

### Exchange

30 of 64 frames, in order, from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;5434#58;deff#58;feb1#58;1991
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;c821#58;d5ff#58;fe9b#58;efc8
  p2->>p3: [1] 0.000 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [2] 0.120 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.157 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [4] 0.370 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [5] 0.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.567 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [7] 0.604 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [8] 0.620 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [9] 0.818 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [10] 0.821 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [11] 1.001 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [12] 1.068 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p4->>p3: [13] 1.269 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [14] 1.327 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.774 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.990 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 2.439 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [19] 3.002 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [20] 3.448 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [21] 3.497 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [22] 3.944 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [23] 4.159 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [24] 4.608 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [25] 5.382 s OpenVPN MessageType: P_CONTROL_HARD_RESET_CLIENT_V2
  p1-->>p0: [26] 5.382 s OpenVPN MessageType: P_CONTROL_HARD_RESET_SERVER_V2
  p0->>p1: [27] 5.382 s SSL Continuation Data
  p1-->>p0: [28] 5.383 s SSL Continuation Data
  p1-->>p0: [29] 5.383 s SSL Continuation Data
  p0->>p1: [30] 5.383 s OpenVPN MessageType: P_ACK_V1
  Note over p0,p1: 34 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19"]
  y-axis "frames"
  bar [10, 7, 1, 4, 2, 14, 2, 4, 2, 2, 2, 0, 2, 2, 2, 4, 2, 0, 1, 1]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "MDNS" : 28
  "OpenVPN" : 28
  "SSL" : 8
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:64 bytes:14132
  ipv6                                   frames:28 bytes:5506
    udp                                  frames:28 bytes:5506
      mdns                               frames:28 bytes:5506
  ip                                     frames:36 bytes:8626
    udp                                  frames:36 bytes:8626
      openvpn                            frames:36 bytes:8626
        tls                              frames:8 bytes:6162
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                18 4330 bytes      18 4296 bytes      36 8626 bytes     5.382010000        13.8621
```

Packets (first 40 of 64) (`tshark -n -r attack-udp-tlscrypt.pcap`):

```text
    1   0.000000 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    2   0.119533 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.9.9.1.1.b.e.f.f.f.e.d …
    3   0.156830 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    4   0.369733 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.9.9.1.1.b.e.f.f.f.e.d …
    5   0.448041 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.566827 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.c.f.e.b.9.e.f.f.f.5.d …
    7   0.604284 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    8   0.620476 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 1.9.9.1.1.b.e.f.f.f.e.d …
    9   0.817714 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.c.f.e.b.9.e.f.f.f.5.d …
   10   0.821101 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5434:deff:feb1:1991 PTR, cache flush dgx-spark.local SRV, cac …
   11   1.000671 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   12   1.068005 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY 8.c.f.e.b.9.e.f.f.f.5.d …
   13   1.268994 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c821:d5ff:fe9b:efc8 PTR, cache flush dgx-spark.local SRV, cac …
   14   1.327493 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   15   1.448003 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.774334 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   17   1.990273 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5434:deff:feb1:1991 PTR, cache flush dgx-spark.local SRV, cac …
   18   2.438550 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c821:d5ff:fe9b:efc8 PTR, cache flush dgx-spark.local SRV, cac …
   19   3.001680 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   20   3.448444 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   21   3.496718 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   22   3.944204 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   23   4.159327 fe80::5434:deff:feb1:1991 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5434:deff:feb1:1991 PTR, cache flush dgx-spark.local SRV, cac …
   24   4.607587 fe80::c821:d5ff:fe9b:efc8 → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c821:d5ff:fe9b:efc8 PTR, cache flush dgx-spark.local SRV, cac …
   25   5.382010   172.28.0.2 → 172.28.0.1   OpenVPN 96 MessageType: P_CONTROL_HARD_RESET_CLIENT_V2
   26   5.382122   172.28.0.1 → 172.28.0.2   OpenVPN 108 MessageType: P_CONTROL_HARD_RESET_SERVER_V2
   27   5.382236   172.28.0.2 → 172.28.0.1   SSL 385 Continuation Data
   28   5.383293   172.28.0.1 → 172.28.0.2   SSL 1248 Continuation Data
   29   5.383306   172.28.0.1 → 172.28.0.2   SSL 1198 Continuation Data
   30   5.383445   172.28.0.2 → 172.28.0.1   OpenVPN 108 MessageType: P_ACK_V1
   31   5.384638   172.28.0.2 → 172.28.0.1   SSL 1248 Continuation Data
   32   5.384647   172.28.0.2 → 172.28.0.1   SSL 1248 Continuation Data
   33   5.384652   172.28.0.2 → 172.28.0.1   SSL 155 Continuation Data
   34   5.384675   172.28.0.1 → 172.28.0.2   OpenVPN 112 MessageType: P_ACK_V1
   35   5.385124   172.28.0.1 → 172.28.0.2   SSL 278 Continuation Data
   36   5.385195   172.28.0.1 → 172.28.0.2   SSL 402 Continuation Data
   37   5.385205   172.28.0.2 → 172.28.0.1   OpenVPN 116 MessageType: P_ACK_V1
   38   5.385306   172.28.0.2 → 172.28.0.1   OpenVPN 120 MessageType: P_ACK_V1
   39   6.484546   172.28.0.1 → 172.28.0.2   OpenVPN 82 MessageType: P_DATA_V2
   40   6.484783   172.28.0.2 → 172.28.0.1   OpenVPN 82 MessageType: P_DATA_V2
… 24 more
```

</details>

## Mechanism: OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap, openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null)
  V-->>G: server replies
```

Attack traces: attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap: openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null).
Benign traces: benign.pcap: random UDP datagrams and a TLS session (openssl s_client) to port 1194.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

### In this trace

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-udp-tlscrypt traffic
```

Real lab capture of mode attack-udp-tlscrypt; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1133 External Remote Services (attack.mitre.org/techniques/T1133/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport == 1194 && udp.payload[0] == 0x38", "min": 1, "claim": "client hard reset V2 (opcode byte cleartext under tls-crypt)"},
  {"filter": "udp.srcport == 1194 && udp.payload[0] == 0x40", "min": 1}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 64 frames (1..10000)
- PASS 'udp.dstport == 1194 && udp.payload[0] == 0x38' matches 1 frame(s), expected 1..∞ [claim: client hard reset V2 (opcode byte cleartext under tls-crypt)]
- PASS 'udp.srcport == 1194 && udp.payload[0] == 0x40' matches 1 frame(s), expected 1..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-udp-tlscrypt"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-udp-tlscrypt.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack-udp-tlscrypt.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack-udp-tlscrypt`
- **Environment:** `MODE=attack-udp-tlscrypt`, `PCAP=attack-udp-tlscrypt`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-udp-tlscrypt.pcap udp or tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh attack-udp-tlscrypt` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh attack-udp-tlscrypt` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `g2suri/tools:1` | `sha256:7965b7b966f0` | — | linux/arm64 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `beeb3a430537924c…` | same |
| [`gen.sh`](../gen.sh) | `7d4b7a597507f97f…` | same |
| [`victim.sh`](../victim.sh) | `e34d7a10d3560adb…` | same |

Generator output (last 15 lines of [`attack-udp-tlscrypt.generator.log`](attack-udp-tlscrypt.generator.log)):

```text
2026-12-05 20:56:19 VERIFY EKU OK
2026-12-05 20:56:19 VERIFY OK: depth=0, CN=server
2026-12-05 20:56:19 peer info: IV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
2026-12-05 20:56:19 peer info: IV_PROTO=746
2026-12-05 20:56:19 P2P mode NCP negotiation result: TLS_export=1, DATA_v2=1, peer-id 499578, cipher=AES-256-GCM
2026-12-05 20:56:19 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 2048 bits RSA, signature: RSA-SHA256, peer temporary key: 253 bits X25519
2026-12-05 20:56:19 [server] Peer Connection Initiated with [AF_INET]172.28.0.1:1194
2026-12-05 20:56:19 TLS: move_session: dest=TM_ACTIVE src=TM_INITIAL reinit_src=1
2026-12-05 20:56:19 TLS: tls_multi_process: initial untrusted session promoted to trusted
2026-12-05 20:56:21 Initialization Sequence Completed
2026-12-05 20:56:21 Data Channel: cipher 'AES-256-GCM', peer-id: 0
2026-12-05 20:56:21 Timers: ping 1
2026-12-05 20:56:31 event_wait : Interrupted system call (fd=-1,code=4)
2026-12-05 20:56:31 Closing TUN/TAP interface
2026-12-05 20:56:31 SIGTERM[hard,] received, process exiting
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-openvpn`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-udp-tlscrypt` with the copy as `<lab-dir>`. It regenerates `out/attack-udp-tlscrypt.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
