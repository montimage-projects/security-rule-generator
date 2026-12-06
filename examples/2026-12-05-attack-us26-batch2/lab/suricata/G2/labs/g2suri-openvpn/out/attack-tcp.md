# attack-tcp.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:52Z; regenerate with: cyberlab doc <lab> attack-tcp.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1133](https://attack.mitre.org/techniques/T1133/) |
| Lab | `g2suri-openvpn` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:01Z |
| Frames | 83 (ether, pcap) |
| Duration | 17.297257 seconds (first packet 2026-12-05 20:56:39.609162 UTC) |
| Size | 16882 bytes |
| SHA-256 | `05fd3952e91381ed584b422b37a7b3c29e7220e5826c743bec192596a8f11d74` |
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
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::709e:4cff:fe40:27db"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::5cbe:c1ff:fe56:ba0d"]
  end
  n1 -- "31 frames" --> n0
  n0 -- "24 frames" --> n1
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
| Attacker | `172.28.0.2` | `ca:0d:e8:82:bc:8a` | `generator` (`g2suri/tools:1`) | 24 | 31 | Docker, while the lab ran |
| Victim | `172.28.0.1` | `1a:7f:8f:3c:58:08` | `victim` (`g2suri/tools:1`) | 31 | 24 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 28 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::709e:4cff:fe40:27db` | `72:9e:4c:40:27:db` | — | 14 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::5cbe:c1ff:fe56:ba0d` | `5e:be:c1:56:ba:0d` | — | 14 | 0 | Docker, while the lab ran |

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

30 of 83 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.28.0.2
  participant p1 as Victim<br/>172.28.0.1
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;709e#58;4cff#58;fe40#58;27db
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;5cbe#58;c1ff#58;fe56#58;ba0d
  p2->>p3: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [2] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [3] 0.028 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [4] 0.028 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [5] 0.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [6] 0.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [7] 0.278 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.278 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.529 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.529 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.729 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.729 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.005 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [14] 1.005 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [15] 1.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.073 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [17] 1.735 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.735 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [19] 3.011 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [20] 3.011 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [21] 3.074 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [22] 3.074 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [23] 3.741 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [24] 3.741 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [25] 5.303 s TCP 32820 → 1194 [SYN]
  p0->>p1: [28] 5.303 s OpenVPN MessageType: P_CONTROL_HARD_RESET_CLIENT_V2
  p1-->>p0: [30] 6.115 s OpenVPN MessageType: P_CONTROL_HARD_RESET_SERVER_V2
  p0->>p1: [32] 6.116 s TLSv1 Client Hello
  p1-->>p0: [34] 6.118 s TLSv1.3 Server Hello, Change Cipher Spec, Application Da…
  p0->>p1: [35] 6.118 s OpenVPN MessageType: P_ACK_V1
  Note over p0,p1: 53 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 1 s, all directions"
  x-axis "seconds since the first frame" ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17"]
  y-axis "frames"
  bar [12, 6, 0, 6, 0, 5, 15, 5, 3, 3, 3, 3, 3, 0, 3, 5, 4, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "MDNS" : 28
  "OpenVPN" : 26
  "TCP" : 22
  "TLSv1.3" : 6
  "TLSv1" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:83 bytes:15530
  ipv6                                   frames:28 bytes:5364
    udp                                  frames:28 bytes:5364
      mdns                               frames:28 bytes:5364
  ip                                     frames:55 bytes:10166
    tcp                                  frames:55 bytes:10166
      openvpn                            frames:33 bytes:8698
        tls                              frames:7 bytes:5962
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                31 5347 bytes      24 4819 bytes      55 10 kB         5.302697000        11.9946
```

Packets (first 40 of 83) (`tshark -n -r attack-tcp.pcap`):

```text
    1   0.000000 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.000027 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    3   0.028203 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.d.7.2.0.4.e.f.f.f.c.4 …
    4   0.028236 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.0.a.b.6.5.e.f.f.f.1.c …
    5   0.073448 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    6   0.073466 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.278257 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.d.7.2.0.4.e.f.f.f.c.4 …
    8   0.278314 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.0.a.b.6.5.e.f.f.f.1.c …
    9   0.529057 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY b.d.7.2.0.4.e.f.f.f.c.4 …
   10   0.529087 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.0.a.b.6.5.e.f.f.f.1.c …
   11   0.729195 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::709e:4cff:fe40:27db PTR, cache flush dgx-spark.local SRV, cac …
   12   0.729224 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5cbe:c1ff:fe56:ba0d PTR, cache flush dgx-spark.local SRV, cac …
   13   1.005045 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   14   1.005069 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.073142 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.073162 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   17   1.734737 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::709e:4cff:fe40:27db PTR, cache flush dgx-spark.local SRV, cac …
   18   1.734766 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5cbe:c1ff:fe56:ba0d PTR, cache flush dgx-spark.local SRV, cac …
   19   3.010876 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   20   3.010905 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   21   3.074409 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   22   3.074431 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   23   3.740707 fe80::709e:4cff:fe40:27db → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::709e:4cff:fe40:27db PTR, cache flush dgx-spark.local SRV, cac …
   24   3.740764 fe80::5cbe:c1ff:fe56:ba0d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::5cbe:c1ff:fe56:ba0d PTR, cache flush dgx-spark.local SRV, cac …
   25   5.302697   172.28.0.2 → 172.28.0.1   TCP 74 32820 → 1194 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707382395 TSecr=0 WS=1024
   26   5.302713   172.28.0.1 → 172.28.0.2   TCP 74 1194 → 32820 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291532059 TSecr=707382395 WS=1024
   27   5.302721   172.28.0.2 → 172.28.0.1   TCP 66 32820 → 1194 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707382395 TSecr=4291532059
   28   5.302762   172.28.0.2 → 172.28.0.1   OpenVPN 82 MessageType: P_CONTROL_HARD_RESET_CLIENT_V2
   29   5.302764   172.28.0.1 → 172.28.0.2   TCP 66 1194 → 32820 [ACK] Seq=1 Ack=17 Win=65536 Len=0 TSval=4291532059 TSecr=707382395
   30   6.115354   172.28.0.1 → 172.28.0.2   OpenVPN 94 MessageType: P_CONTROL_HARD_RESET_SERVER_V2
   31   6.115414   172.28.0.2 → 172.28.0.1   TCP 66 32820 → 1194 [ACK] Seq=17 Ack=29 Win=64512 Len=0 TSval=707383208 TSecr=4291532871
   32   6.115548   172.28.0.2 → 172.28.0.1   TLSv1 371 Client Hello
   33   6.115562   172.28.0.1 → 172.28.0.2   TCP 66 1194 → 32820 [ACK] Seq=29 Ack=322 Win=65536 Len=0 TSval=4291532872 TSecr=707383208
   34   6.117626   172.28.0.1 → 172.28.0.2   TLSv1.3 1290 Server Hello, Change Cipher Spec, Application Data, Application Data
   35   6.117865   172.28.0.2 → 172.28.0.1   OpenVPN 94 MessageType: P_ACK_V1
   36   6.117879   172.28.0.1 → 172.28.0.2   TLSv1.3 1128 Continuation Data
   37   6.120323   172.28.0.2 → 172.28.0.1   TLSv1.3 1290 Change Cipher Spec
   38   6.120456   172.28.0.1 → 172.28.0.2   OpenVPN 98 MessageType: P_ACK_V1
   39   6.120485   172.28.0.2 → 172.28.0.1   TLSv1.3 1224 Continuation Data
   40   6.121279   172.28.0.1 → 172.28.0.2   TLSv1.3 264 Application Data, Application Data
… 43 more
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
  G->>V: attack-tcp traffic
```

Real lab capture of mode attack-tcp; the rule must fire.

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1133 External Remote Services (attack.mitre.org/techniques/T1133/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.dstport == 1194 && tcp.len > 0", "min": 3},
  {"filter": "openvpn.opcode == 0x07", "min": 1},
  {"filter": "openvpn.opcode == 0x08", "min": 1}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 83 frames (1..10000)
- PASS 'tcp.dstport == 1194 && tcp.len > 0' matches 17 frame(s), expected 3..∞
- PASS 'openvpn.opcode == 0x07' matches 1 frame(s), expected 1..∞
- PASS 'openvpn.opcode == 0x08' matches 1 frame(s), expected 1..∞

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack-tcp"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack-tcp.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 5 checks, PASS"]
  s6["out/attack-tcp.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> attack-tcp`
- **Environment:** `MODE=attack-tcp`, `PCAP=attack-tcp`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack-tcp.pcap udp or tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh attack-tcp` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh attack-tcp` |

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

Generator output (last 15 lines of [`attack-tcp.generator.log`](attack-tcp.generator.log)):

```text
2026-12-05 20:56:45 VERIFY EKU OK
2026-12-05 20:56:45 VERIFY OK: depth=0, CN=server
2026-12-05 20:56:45 peer info: IV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
2026-12-05 20:56:45 peer info: IV_PROTO=746
2026-12-05 20:56:45 P2P mode NCP negotiation result: TLS_export=1, DATA_v2=1, peer-id 9100388, cipher=AES-256-GCM
2026-12-05 20:56:45 Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 2048 bits RSA, signature: RSA-SHA256, peer temporary key: 253 bits X25519
2026-12-05 20:56:45 [server] Peer Connection Initiated with [AF_INET]172.28.0.1:1194
2026-12-05 20:56:45 TLS: move_session: dest=TM_ACTIVE src=TM_INITIAL reinit_src=1
2026-12-05 20:56:45 TLS: tls_multi_process: initial untrusted session promoted to trusted
2026-12-05 20:56:46 Initialization Sequence Completed
2026-12-05 20:56:46 Data Channel: cipher 'AES-256-GCM', peer-id: 0
2026-12-05 20:56:46 Timers: ping 1
2026-12-05 20:56:56 event_wait : Interrupted system call (fd=-1,code=4)
2026-12-05 20:56:56 Closing TUN/TAP interface
2026-12-05 20:56:56 SIGTERM[hard,] received, process exiting
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-openvpn`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack-tcp` with the copy as `<lab-dir>`. It regenerates `out/attack-tcp.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
