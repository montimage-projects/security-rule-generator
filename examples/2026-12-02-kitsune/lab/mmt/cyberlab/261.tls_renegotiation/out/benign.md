# benign.pcap

<!-- Written by cyberlab 1.4.0 on 2026-12-02T14:00:27Z; regenerate with: cyberlab doc <lab> benign.pcap -->

3 TLSv1 sessions, each one handshake and one request; rule 261 stays silent.

| | |
|---|---|
| Mission | TLSv1 renegotiations repeated in one session against a TLS server, and normal TLS sessions to the same server, for MMT rule 261 |
| Lab | `261.tls_renegotiation` |
| Origin | **lab capture** |
| Created | 2026-12-02T14:00:25Z |
| Frames | 57 (ether, pcap) |
| Duration | 5.985563 seconds (first packet 2026-12-02 14:00:04.874981 UTC) |
| Size | 10227 bytes |
| SHA-256 | `bb53c21acbe554e91044ac6b7bcc98d13221c19edda8c79a6645311fe462b4b6` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.4.0 |

## Who is who

**Client `172.22.0.2`** (lab service `generator`, built from `tls-image/`) talks to **Server `172.22.0.1`** (lab service `victim`, built from `tls-image/`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>172.22.0.2<br/>service generator<br/>built from tls-image/"]
    n1["Server<br/>172.22.0.1<br/>service victim<br/>built from tls-image/"]
  end
  n0 -- "36 frames" --> n1
  n1 -- "21 frames" --> n0
  n1 -.- cap(["capture: tcpdump in the network namespace of service victim"])
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `172.22.0.2` | `aa:78:f7:b0:3e:9d` | `generator` (built from `tls-image/`) | 36 | 21 | Docker, while the lab ran |
| Server | `172.22.0.1` | `fe:b4:49:2f:bf:69` | `victim` (built from `tls-image/`) | 21 | 36 | Docker, while the lab ran |

_The lab's `generator` service is the client and its `victim` service the server: the generator is called the attacker only in attack traces (name starting with `attack`, or a `Traces:` line saying the rule fires). Docker assigns the addresses on each run._

## What it contains

- **Protocol:** TLSv1 over TCP 443
- **Made for:** mmt-rule-generator (Kitsune issue #89): test_rule.sh --attack/--benign for rule 261, probe_attrs.sh on tcp.p_payload tcp.payload_len
- **Mission scope:** SSL/TLS client-initiated renegotiation DoS (THC-SSL-DOS behaviour) against an openssl s_server speaking TLSv1, for an mmt-security rule
- **Requested:** 2026-12-02: Kitsune SSL Renegotiation rule 261 needs renegotiation traces → attack.pcap, benign.pcap

### Exchange

27 of 57 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>172.22.0.2
  participant p1 as Server<br/>172.22.0.1
  p0->>p1: [1] 0.000 s TCP 59980 → 443 [SYN]
  p0->>p1: [4] 0.000 s TLSv1 Client Hello
  p1-->>p0: [6] 0.003 s TLSv1 Server Hello, Certificate, Server Key Exchange, Ser…
  p0->>p1: [8] 0.003 s TLSv1 Client Key Exchange, Change Cipher Spec, Encrypted …
  p1-->>p0: [9] 0.004 s TLSv1 New Session Ticket, Change Cipher Spec, Encrypted H…
  p0->>p1: [11] 0.975 s TLSv1 Application Data
  p0->>p1: [12] 0.975 s TLSv1 Application Data
  p0->>p1: [14] 1.976 s TLSv1 Encrypted Alert
  p1-->>p0: [16] 1.976 s TLSv1 Encrypted Alert
  p0->>p1: [20] 2.002 s TCP 59994 → 443 [SYN]
  p0->>p1: [23] 2.002 s TLSv1 Client Hello
  p1-->>p0: [25] 2.004 s TLSv1 Server Hello, Certificate, Server Key Exchange, Se…
  p0->>p1: [27] 2.005 s TLSv1 Client Key Exchange, Change Cipher Spec, Encrypted…
  p1-->>p0: [28] 2.006 s TLSv1 New Session Ticket, Change Cipher Spec, Encrypted …
  p0->>p1: [30] 2.980 s TLSv1 Application Data
  p0->>p1: [31] 2.980 s TLSv1 Application Data
  p0->>p1: [33] 3.981 s TLSv1 Encrypted Alert
  p1-->>p0: [35] 3.981 s TLSv1 Encrypted Alert
  p0->>p1: [39] 4.006 s TCP 59996 → 443 [SYN]
  p0->>p1: [42] 4.006 s TLSv1 Client Hello
  p1-->>p0: [44] 4.008 s TLSv1 Server Hello, Certificate, Server Key Exchange, Se…
  p0->>p1: [46] 4.009 s TLSv1 Client Key Exchange, Change Cipher Spec, Encrypted…
  p1-->>p0: [47] 4.009 s TLSv1 New Session Ticket, Change Cipher Spec, Encrypted …
  p0->>p1: [49] 4.985 s TLSv1 Application Data
  p0->>p1: [50] 4.985 s TLSv1 Application Data
  p0->>p1: [52] 5.985 s TLSv1 Encrypted Alert
  p1-->>p0: [54] 5.985 s TLSv1 Encrypted Alert
  Note over p0,p1: 30 more frame(s) not drawn, 30 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.2 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.2", "0.4", "0.6", "0.8", "1", "1.2", "1.4", "1.6", "1.8", "2", "2.2", "2.4", "2.6", "2.8", "3", "3.2", "3.4", "3.6", "3.8", "4", "4.2", "4.4", "4.6", "4.8", "5", "5.2", "5.4", "5.6", "5.8"]
  y-axis "frames"
  bar [10, 0, 0, 0, 3, 0, 0, 0, 0, 6, 10, 0, 0, 0, 3, 0, 0, 0, 0, 6, 10, 0, 0, 0, 3, 0, 0, 0, 0, 6]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 33
  "TLSv1" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:57 bytes:9291
  ip                                     frames:57 bytes:9291
    tcp                                  frames:57 bytes:9291
      tls                                frames:24 bytes:7065
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
172.22.0.2           <-> 172.22.0.1                21 5847 bytes      36 3444 bytes      57 9291 bytes     0.000000000         5.9856
```

Packets (first 40 of 57) (`tshark -n -r benign.pcap`):

```text
    1   0.000000   172.22.0.2 → 172.22.0.1   TCP 74 59980 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737050273 TSecr=0 WS=128
    2   0.000031   172.22.0.1 → 172.22.0.2   TCP 74 443 → 59980 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4053386912 TSecr=2737050273 WS=128
    3   0.000060   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2737050273 TSecr=4053386912
    4   0.000307   172.22.0.2 → 172.22.0.1   TLSv1 170 Client Hello
    5   0.000326   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59980 [ACK] Seq=1 Ack=105 Win=65152 Len=0 TSval=4053386912 TSecr=2737050273
    6   0.002510   172.22.0.1 → 172.22.0.2   TLSv1 1250 Server Hello, Certificate, Server Key Exchange, Server Hello Done
    7   0.002527   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [ACK] Seq=105 Ack=1185 Win=67072 Len=0 TSval=2737050276 TSecr=4053386915
    8   0.003297   172.22.0.2 → 172.22.0.1   TLSv1 171 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
    9   0.003736   172.22.0.1 → 172.22.0.2   TLSv1 320 New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
   10   0.044488   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [ACK] Seq=210 Ack=1439 Win=69888 Len=0 TSval=2737050318 TSecr=4053386916
   11   0.975358   172.22.0.2 → 172.22.0.1   TLSv1 107 Application Data
   12   0.975384   172.22.0.2 → 172.22.0.1   TLSv1 123 Application Data
   13   0.975433   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59980 [ACK] Seq=1439 Ack=308 Win=65152 Len=0 TSval=4053387887 TSecr=2737051248
   14   1.976222   172.22.0.2 → 172.22.0.1   TLSv1 107 Encrypted Alert
   15   1.976253   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [FIN, ACK] Seq=349 Ack=1439 Win=69888 Len=0 TSval=2737052249 TSecr=4053387887
   16   1.976324   172.22.0.1 → 172.22.0.2   TLSv1 107 Encrypted Alert
   17   1.976351   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [ACK] Seq=350 Ack=1480 Win=69888 Len=0 TSval=2737052249 TSecr=4053388888
   18   1.976489   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59980 [FIN, ACK] Seq=1480 Ack=350 Win=65152 Len=0 TSval=4053388889 TSecr=2737052249
   19   1.976510   172.22.0.2 → 172.22.0.1   TCP 66 59980 → 443 [ACK] Seq=350 Ack=1481 Win=69888 Len=0 TSval=2737052250 TSecr=4053388889
   20   2.001765   172.22.0.2 → 172.22.0.1   TCP 74 59994 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737052275 TSecr=0 WS=128
   21   2.001787   172.22.0.1 → 172.22.0.2   TCP 74 443 → 59994 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4053388914 TSecr=2737052275 WS=128
   22   2.001806   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=2737052275 TSecr=4053388914
   23   2.001964   172.22.0.2 → 172.22.0.1   TLSv1 170 Client Hello
   24   2.001974   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59994 [ACK] Seq=1 Ack=105 Win=65152 Len=0 TSval=4053388914 TSecr=2737052275
   25   2.004094   172.22.0.1 → 172.22.0.2   TLSv1 1250 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   26   2.004123   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [ACK] Seq=105 Ack=1185 Win=67072 Len=0 TSval=2737052277 TSecr=4053388916
   27   2.005075   172.22.0.2 → 172.22.0.1   TLSv1 171 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   28   2.005553   172.22.0.1 → 172.22.0.2   TLSv1 320 New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
   29   2.046469   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [ACK] Seq=210 Ack=1439 Win=69888 Len=0 TSval=2737052320 TSecr=4053388918
   30   2.980113   172.22.0.2 → 172.22.0.1   TLSv1 107 Application Data
   31   2.980137   172.22.0.2 → 172.22.0.1   TLSv1 123 Application Data
   32   2.980177   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59994 [ACK] Seq=1439 Ack=308 Win=65152 Len=0 TSval=4053389892 TSecr=2737053253
   33   3.980833   172.22.0.2 → 172.22.0.1   TLSv1 107 Encrypted Alert
   34   3.980856   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [FIN, ACK] Seq=349 Ack=1439 Win=69888 Len=0 TSval=2737054254 TSecr=4053389892
   35   3.980964   172.22.0.1 → 172.22.0.2   TLSv1 107 Encrypted Alert
   36   3.980983   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [ACK] Seq=350 Ack=1480 Win=69888 Len=0 TSval=2737054254 TSecr=4053390893
   37   3.981083   172.22.0.1 → 172.22.0.2   TCP 66 443 → 59994 [FIN, ACK] Seq=1480 Ack=350 Win=65152 Len=0 TSval=4053390893 TSecr=2737054254
   38   3.981098   172.22.0.2 → 172.22.0.1   TCP 66 59994 → 443 [ACK] Seq=350 Ack=1481 Win=69888 Len=0 TSval=2737054254 TSecr=4053390893
   39   4.005705   172.22.0.2 → 172.22.0.1   TCP 74 59996 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737054279 TSecr=0 WS=128
   40   4.005725   172.22.0.1 → 172.22.0.2   TCP 74 443 → 59996 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=4053390918 TSecr=2737054279 WS=128
… 17 more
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
  participant C as Client (s_client)
  participant V as Victim
  loop 3 sessions
    C->>V: one handshake
    C->>V: application data (type 23)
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
  {"filter": "tls.record.content_type == 23", "min": 3, "claim": "application data in each session"},
  {"filter": "tls", "min": 1, "endpoints": 2},
  {"filter": "tls.record.content_type == 22 && tcp.dstport == 443", "max": 9, "claim": "at most 3 client handshake segments per session (3 sessions)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 57 frames (1..10000)
- PASS 'tls.record.content_type == 23' matches 6 frame(s), expected 3..∞ [claim: application data in each session]
- PASS 'tls' matches 24 frame(s), expected 1..∞; 2 distinct source(s), expected >= 2
- PASS 'tls.record.content_type == 22 && tcp.dstport == 443' matches 6 frame(s), expected 0..9 [claim: at most 3 client handshake segments per session (3 sessions)]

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

- **Generator:** lab — the rule counts real record framing per TCP segment, which a crafted trace would invent
- **Server/client:** alpine:3.20 + apk openssl (s_server as victim with -client_renegotiation, because OpenSSL 3 refuses client-initiated renegotiation by default while the older stacks THC-SSL-DOS targets accept it; s_client as generator; the R command calls SSL_renegotiate, the same call THC-SSL-DOS loops on)
- **Command:** `cyberlab run <lab> benign`
- **Environment:** `MODE=benign`, `PCAP=benign`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/benign.pcap tcp port 443` (network of `service:victim`) |
| generator | built from `tls-image/Dockerfile` | `sh /lab/gen.sh` |
| victim | built from `tls-image/Dockerfile` | `openssl s_server -accept 443 -cert /tls/cert.pem -key /tls/key.pem -tls1 -cipher DEFAULT:@SECLEVEL=0 -client_renegotiation` |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-261tls_renegotiation-generator:latest` | `sha256:8b5d8af08e15` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `cyberlab-261tls_renegotiation-victim:latest` | `sha256:ea04ea13cfd3` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| base `alpine:3.20` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`docker-compose.yml`](../docker-compose.yml) | `97b1dd45885d8fe6…` | same |
| [`gen.sh`](../gen.sh) | `bec03d48c9418902…` | same |
| [`tls-image/Dockerfile`](../tls-image/Dockerfile) | `b3ad3c12696e1233…` | same |

Generator output (last 3 lines of [`benign.generator.log`](benign.generator.log)):

```text
session 1 done
session 2 done
session 3 done
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.4.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`261.tls_renegotiation`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> benign` with the copy as `<lab-dir>`. It regenerates `out/benign.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
