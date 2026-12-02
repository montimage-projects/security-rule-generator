# attack.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T14:00:54Z; regenerate with: cyberlab doc <lab> attack.pcap -->

One connection, initial handshake then 30 renegotiations (encrypted handshake records, content type 22); rule 261: 6 client handshake records in one connection within 10 s; fires.

| | |
|---|---|
| Mission | TLSv1 renegotiations repeated in one session against a TLS server, and normal TLS sessions to the same server, for MMT rule 261 |
| Lab | `261.tls_renegotiation` |
| Origin | **lab capture** |
| Created | 2026-12-02T14:00:53Z |
| Frames | 196 (ether, pcap) |
| Duration | 5.001440 seconds (first packet 2026-12-02 14:00:33.076833 UTC) |
| Size | 76491 bytes |
| SHA-256 | `15bed0fe5a30eb2ff4978300404bd58027a29858276b42dea907b77a995ce387` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Attacker `172.22.0.2`** (lab service `generator`, built from `tls-image/`) attacks **Victim `172.22.0.1`** (lab service `victim`, built from `tls-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Attacker<br/>172.22.0.2<br/>service generator<br/>built from tls-image/"]
    n1["Victim<br/>172.22.0.1<br/>service victim<br/>built from tls-image/"]
  end
  n0 -- "130 frames" --> n1
  n1 -- "66 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
  class n0 attacker
  class n1 victim
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Attacker | `172.22.0.2` | `d6:ec:e5:67:da:00` | `generator` (built from `tls-image/`) | 130 | 66 | Docker, while the lab ran |
| Victim | `172.22.0.1` | `22:e7:3e:bc:48:0f` | `victim` (built from `tls-image/`) | 66 | 130 | Docker, while the lab ran |

_The lab's `generator` service is the attacker and its `victim` service the victim: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TLSv1 over TCP 443
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 261, probe_attrs.sh on tcp.p_payload tcp.payload_len
- **Mission scope:** SSL/TLS client-initiated renegotiation DoS (THC-SSL-DOS behaviour) against an openssl s_server speaking TLSv1, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune SSL Renegotiation rule 261 needs renegotiation traces → attack.pcap, benign.pcap

### Exchange

30 of 196 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the victim, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Attacker<br/>172.22.0.2
  participant p1 as Victim<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 44924 → 443 [SYN]
  p0->>p1: [4] 0.000 s TLSv1 Client Hello
  p1-->>p0: [6] 0.001 s TLSv1 Server Hello, Certificate, Server Key Exchange, Ser…
  p0->>p1: [8] 0.002 s TLSv1 Client Key Exchange, Change Cipher Spec, Encrypted …
  p1-->>p0: [9] 0.002 s TLSv1 New Session Ticket, Change Cipher Spec, Encrypted H…
  p0->>p1: [11] 0.977 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [12] 0.980 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [14] 0.981 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [15] 0.981 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [17] 1.078 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [18] 1.079 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [20] 1.080 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [21] 1.080 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [23] 1.179 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [24] 1.180 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [26] 1.181 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [27] 1.181 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [29] 1.280 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [30] 1.282 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [32] 1.283 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [33] 1.284 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [35] 1.380 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [36] 1.381 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [38] 1.382 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [39] 1.382 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [41] 1.481 s TLSv1 Encrypted Handshake Message
  p1-->>p0: [42] 1.482 s TLSv1 Encrypted Handshake Message, Encrypted Handshake M…
  p0->>p1: [44] 1.483 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p1-->>p0: [45] 1.483 s TLSv1 Encrypted Handshake Message, Change Cipher Spec, E…
  p0->>p1: [47] 1.582 s TLSv1 Encrypted Handshake Message
  Note over p0,p1: 166 more frame(s) not drawn, 69 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5"]
  y-axis "frames"
  bar [10, 0, 0, 0, 5, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 10, 14, 9, 11, 11, 0, 0, 0, 0, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TLSv1" : 126
  "TCP" : 70
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:196 bytes:73331
  ip                                     frames:196 bytes:73331
    tcp                                  frames:196 bytes:73331
      tls                                frames:126 bytes:68695
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                66 54 kB         130 18 kB         196 73 kB         0.000000000         5.0014
```

Packets (first 40 of 196) (`tshark -n -r attack.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 44924 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737078475 TSecr=0 WS=128
    2   0.000022   172.22.0.1 → 172.22.0.2   TCP 74 443 → 44924 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4053415114 TSecr=2737078475 WS=128
    3   0.000040   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2737078475 TSecr=4053415114
    4   0.000172   172.22.0.2 → 172.22.0.1   TLSv1 170 Client Hello
    5   0.000180   172.22.0.1 → 172.22.0.2   TCP 66 443 → 44924 [ACK] Seq=1 Ack=105 Win=65152 Len=0 TSval=4053415114 TSecr=2737078475
    6   0.001321   172.22.0.1 → 172.22.0.2   TLSv1 1250 Server Hello, Certificate, Server Key Exchange, Server Hello Done
    7   0.001333   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=105 Ack=1185 Win=67072 Len=0 TSval=2737078476 TSecr=4053415115
    8   0.001875   172.22.0.2 → 172.22.0.1   TLSv1 171 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
    9   0.002187   172.22.0.1 → 172.22.0.2   TLSv1 320 New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
   10   0.042622   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=210 Ack=1439 Win=69888 Len=0 TSval=2737078518 TSecr=4053415116
   11   0.977369   172.22.0.2 → 172.22.0.1   TLSv1 219 Encrypted Handshake Message
   12   0.979782   172.22.0.1 → 172.22.0.2   TLSv1 1382 Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message
   13   0.979809   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=363 Ack=2755 Win=72832 Len=0 TSval=2737079455 TSecr=4053416094
   14   0.980707   172.22.0.2 → 172.22.0.1   TLSv1 237 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   15   0.981216   172.22.0.1 → 172.22.0.2   TLSv1 381 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   16   1.021602   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=534 Ack=3070 Win=75136 Len=0 TSval=2737079497 TSecr=4053416095
   17   1.078096   172.22.0.2 → 172.22.0.1   TLSv1 219 Encrypted Handshake Message
   18   1.078896   172.22.0.1 → 172.22.0.2   TLSv1 1382 Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message
   19   1.078914   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=687 Ack=4386 Win=74496 Len=0 TSval=2737079554 TSecr=4053416193
   20   1.079547   172.22.0.2 → 172.22.0.1   TLSv1 237 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   21   1.079828   172.22.0.1 → 172.22.0.2   TLSv1 381 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   22   1.121592   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=858 Ack=4701 Win=75136 Len=0 TSval=2737079597 TSecr=4053416194
   23   1.178791   172.22.0.2 → 172.22.0.1   TLSv1 219 Encrypted Handshake Message
   24   1.180152   172.22.0.1 → 172.22.0.2   TLSv1 1382 Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message
   25   1.180187   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1011 Ack=6017 Win=74496 Len=0 TSval=2737079655 TSecr=4053416294
   26   1.180735   172.22.0.2 → 172.22.0.1   TLSv1 237 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   27   1.181009   172.22.0.1 → 172.22.0.2   TLSv1 381 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   28   1.222598   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1182 Ack=6332 Win=75136 Len=0 TSval=2737079698 TSecr=4053416295
   29   1.279535   172.22.0.2 → 172.22.0.1   TLSv1 219 Encrypted Handshake Message
   30   1.282099   172.22.0.1 → 172.22.0.2   TLSv1 1382 Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message
   31   1.282134   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1335 Ack=7648 Win=74496 Len=0 TSval=2737079757 TSecr=4053416396
   32   1.283057   172.22.0.2 → 172.22.0.1   TLSv1 237 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   33   1.283556   172.22.0.1 → 172.22.0.2   TLSv1 381 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   34   1.324614   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1506 Ack=7963 Win=75136 Len=0 TSval=2737079800 TSecr=4053416397
   35   1.380201   172.22.0.2 → 172.22.0.1   TLSv1 219 Encrypted Handshake Message
   36   1.381008   172.22.0.1 → 172.22.0.2   TLSv1 1382 Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message, Encrypted Handshake Message
   37   1.381024   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1659 Ack=9279 Win=74496 Len=0 TSval=2737079856 TSecr=4053416495
   38   1.381778   172.22.0.2 → 172.22.0.1   TLSv1 237 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   39   1.382129   172.22.0.1 → 172.22.0.2   TLSv1 381 Encrypted Handshake Message, Change Cipher Spec, Encrypted Handshake Message
   40   1.422599   172.22.0.2 → 172.22.0.1   TCP 66 44924 → 443 [ACK] Seq=1830 Ack=9594 Win=75136 Len=0 TSval=2737079898 TSecr=4053416496
… 156 more
```

</details>

## Mechanism: TLS renegotiation DoS

**Who is who:** the attacker is the lab's `generator` service (openssl s_client); the victim is the `victim` service (openssl s_server on 443, TLSv1). Addresses change per run: each `out/<trace>.md` lists them.

```mermaid
sequenceDiagram
  participant A as Attacker (s_client)
  participant V as Victim (s_server :443)
  A->>V: ClientHello (record type 22)
  V-->>A: ServerHello, Certificate, ServerHelloDone
  A->>V: ClientKeyExchange, ChangeCipherSpec, Finished
  loop 30 renegotiations
    A->>V: encrypted ClientHello (record type 22)
    V-->>A: encrypted handshake (RSA private-key work on the server)
    A->>V: encrypted ClientKeyExchange, CCS, Finished
  end
```

A full handshake costs the server far more CPU than the client. THC-SSL-DOS opens a connection and calls SSL_renegotiate in a loop, so one TCP connection carries handshake after handshake. The handshake messages are encrypted after the first one, but each TLS record header (content type 22, version, length) stays in clear text at the start of the segment, which is what a detector counts.

### In this trace

```mermaid
sequenceDiagram
  participant A as Attacker
  participant V as Victim
  A->>V: initial handshake
  loop 30 times, 100 ms apart
    A->>V: renegotiation handshake records (type 22)
    V-->>A: handshake records (type 22)
  end
```

### References

- https://www.rfc-editor.org/rfc/rfc5746
- https://github.com/azet/thc-tls-dos (THC-SSL-DOS source: SSL_renegotiate loop)
- https://www.cve.org/CVERecord?id=CVE-2011-1473

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tls.record.content_type == 22 && tcp.dstport == 443", "min": 40, "claim": "client handshake records: the first handshake plus 30 encrypted renegotiation handshakes in one connection"},
  {"filter": "tcp.flags.syn == 1 && tcp.flags.ack == 0", "max": 1, "claim": "one TCP connection"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 196 frames (1..10000)
- PASS 'tls.record.content_type == 22 && tcp.dstport == 443' matches 62 frame(s), expected 40..∞ [claim: client handshake records: the first handshake plus 30 encrypted renegotiation handshakes in one connection]
- PASS 'tcp.flags.syn == 1 && tcp.flags.ack == 0' matches 1 frame(s), expected 0..1 [claim: one TCP connection]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode attack"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/attack.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 4 checks, PASS"]
  s6["out/attack.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the rule counts real record framing per TCP segment, which a crafted trace would invent
- **Server/client:** alpine:3.20 + apk openssl (s_server as victim with -client_renegotiation, because OpenSSL 3 refuses client-initiated renegotiation by default while the older stacks THC-SSL-DOS targets accept it; s_client as generator; the R command calls SSL_renegotiate, the same call THC-SSL-DOS loops on)
- **Command:** `cyberlab run <lab> attack`
- **Environment:** `MODE=attack`, `PCAP=attack`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/attack.pcap tcp port 443` (network of `service:victim`) |
| generator | built from `tls-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `tls-image/Dockerfile` | `openssl s_server -accept 443 -cert /tls/cert.pem -key /tls/key.pem -tls1 -cipher DEFAULT:@SECLEVEL=0 -client_renegotiation` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-261tls_renegotiation-victim:latest` | `sha256:1eeda335533e` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-261tls_renegotiation-generator:latest` | `sha256:3054a35c97fe` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `97b1dd45885d8fe6…` | same |
| [`gen.sh`](../gen.sh) | `bec03d48c9418902…` | same |
| [`tls-image/Dockerfile`](../tls-image/Dockerfile) | `b3ad3c12696e1233…` | same |

Generator output (last 1 lines of [`attack.generator.log`](attack.generator.log)):

```text
30
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`261.tls_renegotiation`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> attack` with the copy as `<lab-dir>`. It regenerates `out/attack.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
