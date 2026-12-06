# benign.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:06:52Z; regenerate with: cyberlab doc <lab> benign.pcap -->

See mechanism.md.

| | |
|---|---|
| Mission | OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port, for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2) |
| Standards | [T1133](https://attack.mitre.org/techniques/T1133/) |
| Lab | `g2suri-openvpn` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:57:25Z |
| Frames | 48 (ether, pcap) |
| Duration | 7.204945 seconds (first packet 2026-12-05 20:57:05.269974 UTC) |
| Size | 15432 bytes |
| SHA-256 | `de2c4c5d57dc454058a6a3b34faf5072ef3fbc4796a5fee57721706893e7b6a0` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `172.28.0.2`** (lab service `generator`, `g2suri/tools:1`) talks to **Server `172.28.0.1`** (lab service `victim`, `g2suri/tools:1`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it. 3 other address(es) appear in the table.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.28.0.2<br/>service generator<br/>g2suri/tools:1"]
    n1["Server<br/>172.28.0.1<br/>service victim<br/>g2suri/tools:1"]
    n2["Other (multicast)<br/>ff02::fb"]
    n3["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::c472:baff:fe69:27fa"]
    n4["Other (no lab container had it: spoofed or outside the lab)<br/>fe80::e4a6:e2ff:fe39:97d"]
  end
  n0 -- "14 frames" --> n1
  n3 -- "13 frames" --> n2
  n4 -- "13 frames" --> n2
  n1 -- "8 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.28.0.2` | `8a:a2:22:6d:b2:7a` | `generator` (`g2suri/tools:1`) | 14 | 8 | Docker, while the lab ran |
| Server | `172.28.0.1` | `42:cd:dd:62:2b:da` | `victim` (`g2suri/tools:1`) | 8 | 14 | Docker, while the lab ran |
| Other (multicast) | `ff02::fb` | — | — | 0 | 26 | the address itself |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::c472:baff:fe69:27fa` | `c6:72:ba:69:27:fa` | — | 13 | 0 | Docker, while the lab ran |
| Other (no lab container had it: spoofed or outside the lab) | `fe80::e4a6:e2ff:fe39:97d` | `e6:a6:e2:39:09:7d` | — | 13 | 0 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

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

30 of 48 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.28.0.2
  participant p1 as Server<br/>172.28.0.1
  participant p2 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;c472#58;baff#58;fe69#58;27fa
  participant p3 as Other (multicast)<br/>ff02#58;#58;fb
  participant p4 as Other (no lab container had it: spoofed or outside the lab)<br/>fe80#58;#58;e4a6#58;e2ff#58;fe39#58;97d
  p2->>p3: [1] 0.000 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p2->>p3: [2] 0.010 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [3] 0.012 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p4->>p3: [4] 0.190 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local P…
  p4->>p3: [5] 0.201 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [6] 0.204 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; que…
  p2->>p3: [7] 0.261 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [8] 0.452 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p2->>p3: [9] 0.511 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.lo…
  p4->>p3: [10] 0.702 s MDNS Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.l…
  p2->>p3: [11] 0.711 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [12] 0.902 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [13] 1.013 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [14] 1.047 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [15] 1.203 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [16] 1.239 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [17] 1.760 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [18] 1.950 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p2->>p3: [19] 3.014 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p2->>p3: [20] 3.097 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p4->>p3: [21] 3.204 s MDNS Standard query 0x0000 PTR _ipps._tcp.local, #quot;QM#quot; qu…
  p4->>p3: [22] 3.288 s MDNS Standard query response 0x0000 PTR _ssh._tcp.local …
  p2->>p3: [23] 3.808 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p4->>p3: [24] 3.999 s MDNS Standard query response 0x0000 TXT, cache flush AAA…
  p0->>p1: [25] 4.836 s OpenVPN MessageType: Unknown Messagetype[Malformed Packe…
  p0->>p1: [26] 5.838 s OpenVPN MessageType: Unknown Messagetype[Malformed Packe…
  p0->>p1: [27] 5.840 s OpenVPN MessageType: Unknown Messagetype
  p0->>p1: [28] 5.864 s TCP 41290 → 1194 [SYN]
  p0->>p1: [31] 5.864 s TCP 41290 → 1194 [PSH, ACK]
  p1-->>p0: [33] 5.866 s TCP 1194 → 41290 [PSH, ACK]
  Note over p0,p1: 18 more frame(s) not drawn, 9 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7"]
  y-axis "frames"
  bar [8, 4, 4, 2, 0, 0, 4, 2, 0, 1, 0, 21, 0, 0, 2]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "MDNS" : 26
  "TCP" : 18
  "OpenVPN" : 4
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:48 bytes:14640
  ipv6                                   frames:26 bytes:5150
    udp                                  frames:26 bytes:5150
      mdns                               frames:26 bytes:5150
  ip                                     frames:22 bytes:9490
    udp                                  frames:3 bytes:726
      openvpn                            frames:3 bytes:726
        _ws.malformed                    frames:2 bytes:484
    tcp                                  frames:19 bytes:8764
      openvpn                            frames:1 bytes:5241
        tcp.segments                     frames:1 bytes:5241
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.28.0.2           <-> 172.28.0.1                 8 7593 bytes      14 1897 bytes      22 9490 bytes     4.836399000         1.0315
```

Packets (first 40 of 48) (`tshark -n -r benign.pcap`):

```text
    1   0.000000 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    2   0.010103 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY a.f.7.2.9.6.e.f.f.f.a.b …
    3   0.012278 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    4   0.190318 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
    5   0.201484 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.9.0.9.3.e.f.f.f.2.e. …
    6   0.203673 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
    7   0.260883 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY a.f.7.2.9.6.e.f.f.f.a.b …
    8   0.451682 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.9.0.9.3.e.f.f.f.2.e. …
    9   0.511256 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY a.f.7.2.9.6.e.f.f.f.a.b …
   10   0.701964 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 278 Standard query 0x0000 ANY dgx-spark SSH._ssh._tcp.local, "QM" question ANY dgx-spark.local, "QM" question ANY d.7.9.0.9.3.e.f.f.f.2.e. …
   11   0.711217 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c472:baff:fe69:27fa PTR, cache flush dgx-spark.local SRV, cac …
   12   0.902221 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::e4a6:e2ff:fe39:97d PTR, cache flush dgx-spark.local SRV, cache …
   13   1.012875 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   14   1.047058 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   15   1.203424 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   16   1.238572 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 154 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local
   17   1.759745 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c472:baff:fe69:27fa PTR, cache flush dgx-spark.local SRV, cac …
   18   1.950391 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::e4a6:e2ff:fe39:97d PTR, cache flush dgx-spark.local SRV, cache …
   19   3.014206 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   20   3.096530 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spa …
   21   3.203873 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 107 Standard query 0x0000 PTR _ipps._tcp.local, "QM" question PTR _ipp._tcp.local, "QM" question
   22   3.288172 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 225 Standard query response 0x0000 PTR _ssh._tcp.local PTR dgx-spark SSH._ssh._tcp.local TXT, cache flush SRV, cache flush 0 0 22 dgx-spar …
   23   3.807881 fe80::c472:baff:fe69:27fa → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::c472:baff:fe69:27fa PTR, cache flush dgx-spark.local SRV, cac …
   24   3.999318 fe80::e4a6:e2ff:fe39:97d → ff02::fb     MDNS 260 Standard query response 0x0000 TXT, cache flush AAAA, cache flush fe80::e4a6:e2ff:fe39:97d PTR, cache flush dgx-spark.local SRV, cache …
   25   4.836399   172.28.0.2 → 172.28.0.1   OpenVPN 242 MessageType: Unknown Messagetype[Malformed Packet]
   26   5.838337   172.28.0.2 → 172.28.0.1   OpenVPN 242 MessageType: Unknown Messagetype[Malformed Packet]
   27   5.839714   172.28.0.2 → 172.28.0.1   OpenVPN 242 MessageType: Unknown Messagetype
   28   5.863535   172.28.0.2 → 172.28.0.1   TCP 74 41290 → 1194 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=707408616 TSecr=0 WS=1024
   29   5.863571   172.28.0.1 → 172.28.0.2   TCP 74 1194 → 41290 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4291558281 TSecr=707408616 WS=1024
   30   5.863589   172.28.0.2 → 172.28.0.1   TCP 66 41290 → 1194 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=707408617 TSecr=4291558281
   31   5.863767   172.28.0.2 → 172.28.0.1   TCP 359 41290 → 1194 [PSH, ACK] Seq=1 Ack=1 Win=64512 Len=293 TSval=707408617 TSecr=4291558281 [TCP segment of a reassembled PDU]
   32   5.863780   172.28.0.1 → 172.28.0.2   TCP 66 1194 → 41290 [ACK] Seq=1 Ack=294 Win=65536 Len=0 TSval=4291558281 TSecr=707408617
   33   5.866164   172.28.0.1 → 172.28.0.2   TCP 1414 1194 → 41290 [PSH, ACK] Seq=1 Ack=294 Win=65536 Len=1348 TSval=4291558283 TSecr=707408617 [TCP segment of a reassembled PDU]
   34   5.866193   172.28.0.2 → 172.28.0.1   TCP 66 41290 → 1194 [ACK] Seq=294 Ack=1349 Win=67584 Len=0 TSval=707408619 TSecr=4291558283
   35   5.867522   172.28.0.2 → 172.28.0.1   TCP 146 41290 → 1194 [PSH, ACK] Seq=294 Ack=1349 Win=67584 Len=80 TSval=707408620 TSecr=4291558283 [TCP segment of a reassembled PDU]
   36   5.867614   172.28.0.2 → 172.28.0.1   TCP 106 41290 → 1194 [PSH, ACK] Seq=374 Ack=1349 Win=67584 Len=40 TSval=707408621 TSecr=4291558283 [TCP segment of a reassembled PDU]
   37   5.867638   172.28.0.1 → 172.28.0.2   TCP 321 1194 → 41290 [PSH, ACK] Seq=1349 Ack=414 Win=65536 Len=255 TSval=4291558285 TSecr=707408620 [TCP segment of a reassembled PDU]
   38   5.867701   172.28.0.1 → 172.28.0.2   TCP 321 1194 → 41290 [PSH, ACK] Seq=1604 Ack=414 Win=65536 Len=255 TSval=4291558285 TSecr=707408620 [TCP segment of a reassembled PDU]
   39   5.867748   172.28.0.2 → 172.28.0.1   TCP 66 41290 → 1194 [ACK] Seq=414 Ack=1859 Win=73728 Len=0 TSval=707408621 TSecr=4291558285
   40   5.867822   172.28.0.1 → 172.28.0.2   OpenVPN 5241 MessageType: Unknown Messagetype
… 8 more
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
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

### References

- [MITRE ATT&CK](https://attack.mitre.org/) — T1133 External Remote Services (attack.mitre.org/techniques/T1133/)

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "udp.dstport == 1194", "min": 3},
  {"filter": "tcp.dstport == 1194 && tcp.payload[0] == 0x16", "min": 1, "claim": "a TLS ClientHello record to port 1194"},
  {"filter": "openvpn.opcode == 0x07", "max": 0}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 48 frames (1..10000)
- PASS 'udp.dstport == 1194' matches 3 frame(s), expected 3..∞
- PASS 'tcp.dstport == 1194 && tcp.payload[0] == 0x16' matches 1 frame(s), expected 1..∞ [claim: a TLS ClientHello record to port 1194]
- PASS 'openvpn.opcode == 0x07' matches 0 frame(s), expected 0..0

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

- **Generator:** lab — the real tool runs in the lab image g2suri/tools:1 (Ubuntu 24.04 packages, pinned-source builds of dnscat2/dnschef/DHCPig)
- **Server/client:** g2suri/tools:1 (images/tools/Dockerfile in the writer work dir)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=900`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap udp or tcp` (network of `service:victim`) |
| generator | `g2suri/tools:1` | `bash /lab/gen.sh benign` |
| victim | `g2suri/tools:1` | `bash /lab/victim.sh benign` |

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

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`g2suri-openvpn`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
