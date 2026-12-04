# internet-scan.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-04T11:22:33Z; regenerate with: cyberlab doc <lab> internet-scan.pcap -->

Benign: 3 internet sources each send one SYN to ports 23, 445 and 3389; port 23 answers RST/ACK, 445 and 3389 answer SYN/ACK; no payload; the generator sends nothing.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-04T11:22:31Z |
| Frames | 44 (ether, pcap) |
| Duration | 2.535635 seconds (first packet 2026-12-04 11:22:12.823835 UTC) |
| Size | 3716 bytes |
| SHA-256 | `6a3b761a89f257c11505db0779fda9e24d6ad15ff02ae94623b4d249f72f8b45` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.179`** (lab service `internet-3`, `python:3.12-slim`); **Client `198.51.100.178`** (lab service `internet-2`, `python:3.12-slim`); **Client `198.51.100.177`** (lab service `internet-1`, `python:3.12-slim`); **Server `198.51.100.162`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.179<br/>service internet-3<br/>python:3.12-slim"]
    n1["Client<br/>198.51.100.178<br/>service internet-2<br/>python:3.12-slim"]
    n2["Client<br/>198.51.100.177<br/>service internet-1<br/>python:3.12-slim"]
    n3["Server<br/>198.51.100.162<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n1 -- "9 frames" --> n3
  n2 -- "9 frames" --> n3
  n0 -- "9 frames" --> n3
  n3 -- "7 frames" --> n0
  n3 -- "5 frames" --> n1
  n3 -- "5 frames" --> n2
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.179` | `e2:5e:12:fd:e0:9b` | `internet-3` (`python:3.12-slim`) | 9 | 7 | `Roles:` line in mechanism.md |
| Client | `198.51.100.178` | `a2:d9:03:ae:f7:dc` | `internet-2` (`python:3.12-slim`) | 9 | 5 | `Roles:` line in mechanism.md |
| Client | `198.51.100.177` | `02:07:c4:ca:52:88` | `internet-1` (`python:3.12-slim`) | 9 | 5 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `26:31:b0:ca:3b:d1` | `victim` (`nginx:1.27-alpine`) | 17 | 27 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.

### Exchange

30 of 44 frames, in order (pure TCP ACKs left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.179
  participant p1 as Client<br/>198.51.100.178
  participant p2 as Client<br/>198.51.100.177
  participant p3 as Server<br/>198.51.100.162
  p1->>p3: [1] 0.000 s TCP 50924 → 23 [SYN]
  p3-->>p1: [2] 0.000 s TCP 23 → 50924 [RST, ACK]
  p2->>p3: [3] 0.057 s TCP 52014 → 23 [SYN]
  p3-->>p2: [4] 0.057 s TCP 23 → 52014 [RST, ACK]
  p0->>p3: [5] 0.535 s TCP 51534 → 23 [SYN]
  p3-->>p0: [6] 0.535 s TCP 23 → 51534 [RST, ACK]
  p1->>p3: [7] 1.000 s TCP 42400 → 445 [SYN]
  p3-->>p1: [8] 1.000 s TCP 445 → 42400 [SYN, ACK]
  p1->>p3: [10] 1.000 s TCP 42400 → 445 [FIN, ACK]
  p3-->>p1: [11] 1.001 s TCP 445 → 42400 [FIN, ACK]
  p2->>p3: [13] 1.057 s TCP 35004 → 445 [SYN]
  p3-->>p2: [14] 1.057 s TCP 445 → 35004 [SYN, ACK]
  p2->>p3: [16] 1.057 s TCP 35004 → 445 [FIN, ACK]
  p3-->>p2: [17] 1.058 s TCP 445 → 35004 [FIN, ACK]
  p0->>p3: [19] 1.535 s TCP 59776 → 445 [SYN]
  p3-->>p0: [20] 1.535 s TCP 445 → 59776 [SYN, ACK]
  p0->>p3: [22] 1.535 s TCP 59776 → 445 [FIN, ACK]
  p3-->>p0: [24] 1.536 s TCP 445 → 59776 [FIN, ACK]
  p1->>p3: [26] 2.001 s TCP 50192 → 3389 [SYN]
  p3-->>p1: [27] 2.001 s TCP 3389 → 50192 [SYN, ACK]
  p1->>p3: [29] 2.001 s TCP 50192 → 3389 [FIN, ACK]
  p3-->>p1: [30] 2.001 s TCP 3389 → 50192 [FIN, ACK]
  p2->>p3: [32] 2.057 s TCP 36230 → 3389 [SYN]
  p3-->>p2: [33] 2.058 s TCP 3389 → 36230 [SYN, ACK]
  p2->>p3: [35] 2.058 s TCP 36230 → 3389 [FIN, ACK]
  p3-->>p2: [36] 2.058 s TCP 3389 → 36230 [FIN, ACK]
  p0->>p3: [38] 2.535 s TCP 33090 → 3389 [SYN]
  p3-->>p0: [39] 2.535 s TCP 3389 → 33090 [SYN, ACK]
  p0->>p3: [41] 2.535 s TCP 33090 → 3389 [FIN, ACK]
  p3-->>p0: [43] 2.536 s TCP 3389 → 33090 [FIN, ACK]
  Note over p0,p1: 14 more frame(s) not drawn, 14 of them pure TCP ACKs
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.1 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "2", "2.1", "2.2", "2.3", "2.4", "2.5"]
  y-axis "frames"
  bar [4, 0, 0, 0, 0, 2, 0, 0, 0, 0, 12, 0, 0, 0, 0, 7, 0, 0, 0, 0, 12, 0, 0, 0, 0, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 44
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:44 bytes:2988
  ip                                     frames:44 bytes:2988
    tcp                                  frames:44 bytes:2988
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.179       <-> 198.51.100.162             7 466 bytes       9 618 bytes      16 1084 bytes     0.534682000         2.0010
198.51.100.178       <-> 198.51.100.162             5 334 bytes       9 618 bytes      14 952 bytes     0.000000000         2.0013
198.51.100.177       <-> 198.51.100.162             5 334 bytes       9 618 bytes      14 952 bytes     0.056939000         2.0010
```

Packets (first 40 of 44) (`tshark -n -r internet-scan.pcap`):

```text
    1   0.000000 198.51.100.178 → 198.51.100.162 TCP 74 50924 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3923681440 TSecr=0 WS=128
    2   0.000029 198.51.100.162 → 198.51.100.178 TCP 54 23 → 50924 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.056939 198.51.100.177 → 198.51.100.162 TCP 74 52014 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3251873836 TSecr=0 WS=128
    4   0.056958 198.51.100.162 → 198.51.100.177 TCP 54 23 → 52014 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.534682 198.51.100.179 → 198.51.100.162 TCP 74 51534 → 23 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3148910395 TSecr=0 WS=128
    6   0.534695 198.51.100.162 → 198.51.100.179 TCP 54 23 → 51534 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   1.000300 198.51.100.178 → 198.51.100.162 TCP 74 42400 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3923682440 TSecr=0 WS=128
    8   1.000319 198.51.100.162 → 198.51.100.178 TCP 74 445 → 42400 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3658177923 TSecr=3923682440 WS=128
    9   1.000334 198.51.100.178 → 198.51.100.162 TCP 66 42400 → 445 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3923682440 TSecr=3658177923
   10   1.000365 198.51.100.178 → 198.51.100.162 TCP 66 42400 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3923682440 TSecr=3658177923
   11   1.000649 198.51.100.162 → 198.51.100.178 TCP 66 445 → 42400 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=3658177924 TSecr=3923682440
   12   1.000679 198.51.100.178 → 198.51.100.162 TCP 66 42400 → 445 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=3923682441 TSecr=3658177924
   13   1.057222 198.51.100.177 → 198.51.100.162 TCP 74 35004 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3251874836 TSecr=0 WS=128
   14   1.057238 198.51.100.162 → 198.51.100.177 TCP 74 445 → 35004 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3756168680 TSecr=3251874836 WS=128
   15   1.057250 198.51.100.177 → 198.51.100.162 TCP 66 35004 → 445 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3251874836 TSecr=3756168680
   16   1.057273 198.51.100.177 → 198.51.100.162 TCP 66 35004 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3251874836 TSecr=3756168680
   17   1.057647 198.51.100.162 → 198.51.100.177 TCP 66 445 → 35004 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=3756168681 TSecr=3251874836
   18   1.057676 198.51.100.177 → 198.51.100.162 TCP 66 35004 → 445 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=3251874837 TSecr=3756168681
   19   1.535034 198.51.100.179 → 198.51.100.162 TCP 74 59776 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3148911395 TSecr=0 WS=128
   20   1.535082 198.51.100.162 → 198.51.100.179 TCP 74 445 → 59776 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=771110091 TSecr=3148911395 WS=128
   21   1.535115 198.51.100.179 → 198.51.100.162 TCP 66 59776 → 445 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3148911395 TSecr=771110091
   22   1.535183 198.51.100.179 → 198.51.100.162 TCP 66 59776 → 445 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3148911395 TSecr=771110091
   23   1.535603 198.51.100.162 → 198.51.100.179 TCP 66 445 → 59776 [ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=771110092 TSecr=3148911395
   24   1.535914 198.51.100.162 → 198.51.100.179 TCP 66 445 → 59776 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=771110092 TSecr=3148911395
   25   1.535977 198.51.100.179 → 198.51.100.162 TCP 66 59776 → 445 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=3148911396 TSecr=771110092
   26   2.000715 198.51.100.178 → 198.51.100.162 TCP 74 50192 → 3389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3923683441 TSecr=0 WS=128
   27   2.000745 198.51.100.162 → 198.51.100.178 TCP 74 3389 → 50192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3658178924 TSecr=3923683441 WS=128
   28   2.000767 198.51.100.178 → 198.51.100.162 TCP 66 50192 → 3389 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3923683441 TSecr=3658178924
   29   2.000804 198.51.100.178 → 198.51.100.162 TCP 66 50192 → 3389 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3923683441 TSecr=3658178924
   30   2.001257 198.51.100.162 → 198.51.100.178 TCP 66 3389 → 50192 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=3658178924 TSecr=3923683441
   31   2.001293 198.51.100.178 → 198.51.100.162 TCP 66 50192 → 3389 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=3923683441 TSecr=3658178924
   32   2.057485 198.51.100.177 → 198.51.100.162 TCP 74 36230 → 3389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3251875836 TSecr=0 WS=128
   33   2.057518 198.51.100.162 → 198.51.100.177 TCP 74 3389 → 36230 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3756169680 TSecr=3251875836 WS=128
   34   2.057540 198.51.100.177 → 198.51.100.162 TCP 66 36230 → 3389 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3251875836 TSecr=3756169680
   35   2.057576 198.51.100.177 → 198.51.100.162 TCP 66 36230 → 3389 [FIN, ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3251875836 TSecr=3756169680
   36   2.057876 198.51.100.162 → 198.51.100.177 TCP 66 3389 → 36230 [FIN, ACK] Seq=1 Ack=2 Win=65280 Len=0 TSval=3756169681 TSecr=3251875836
   37   2.057914 198.51.100.177 → 198.51.100.162 TCP 66 36230 → 3389 [ACK] Seq=2 Ack=2 Win=64256 Len=0 TSval=3251875837 TSecr=3756169681
   38   2.535372 198.51.100.179 → 198.51.100.162 TCP 74 33090 → 3389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3148912395 TSecr=0 WS=128
   39   2.535385 198.51.100.162 → 198.51.100.179 TCP 74 3389 → 33090 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=771111091 TSecr=3148912395 WS=128
   40   2.535394 198.51.100.179 → 198.51.100.162 TCP 66 33090 → 3389 [ACK] Seq=1 Ack=1 Win=64256 Len=0 TSval=3148912395 TSecr=771111091
… 4 more
```

</details>

## Mechanism: noisy benign background traffic (eight scenarios)

**Who is who:** the client of the four workstation scenarios is the lab's `generator` service, a HOME_NET workstation (198.51.100.163, pinned); the clients of the three internet scenarios are `internet-1`, `internet-2` and `internet-3` (198.51.100.177-179, pinned in 198.51.100.176/28), and in those modes the generator only waits for them and sends nothing. The clients of tls-retry-reset-nat are `home-1` .. `home-5` (198.51.100.226-230 on the internal home network 198.51.100.224/28) behind the `router` service, a home NAT router whose lab-side address is 198.51.100.180; the generator again only coordinates. The server is the `victim` service (198.51.100.162, pinned): nginx on port 80, port 443 left closed, and the `responders` sidecar in the victim's network namespace answering DNS (udp 53), SMB (tcp 445) and RDP (tcp 3389) on the same address. These are pinned TEST-NET stand-ins: a consumer sets `HOME_NET` to 198.51.100.160/28 so the internet sources count as external.

```mermaid
sequenceDiagram
  participant W as Workstation (generator)
  participant V as Victim (nginx and responders)
  participant I as Internet sources (internet-1..3)
  participant R as Home NAT router (home-1..5 behind it)
  W->>V: idle HTTP keep-alives, HTTPS retries, page load, DNS lookups
  V-->>W: ACKs, RST/ACK, HTTP 200, DNS answers
  I->>V: RDP connection requests, SMB IPC$ sessions, SYN probes
  V-->>I: Connection Confirm, SMB responses, SYN/ACK or RST/ACK
  R->>V: HTTPS retries from 5 devices, one address
  V-->>R: RST/ACK
```

Every scenario is ordinary traffic that a network carries all day, and each one has made a rule false-alarm: the benign traces of montimage-projects/security-rule-generator#91 were tidy, so rules that were silent in the lab fired on real traffic. A rule must stay silent on these traces unless its attack class excludes the scenario (`references/mission.md` → *Benign scenario library*).

What a detector sees, per scenario: a one-byte segment on an idle web connection that is neither HTTP nor TLS (win-keepalive); a burst of RST/ACK with sequence number 0 from a closed port (tls-retry-reset, internet-scan); many requests over a few persistent connections (browser-cdn-burst); AAAA and A lookups (dns); an RDP connection request from an external host answered by the victim (rdp); an anonymous IPC$ tree connect from an external host (smb); single SYN probes to 23, 445 and 3389 from several external hosts (internet-scan); bursts of 30 RST/ACK with sequence number 0 to one NAT address, 3 s apart (tls-retry-reset-nat).

How this lab produces it: real TCP stacks and servers. The only hand-built bytes are the keep-alive probe (the Linux kernel sends an empty keep-alive, so the workstation injects the one-byte variant through a raw socket, copying the connection's own sequence, acknowledgment, window and options) and the SMB and RDP responders' replies, which follow [MS-CIFS] and [MS-RDPBCGR] only as far as connection set-up.

### In this trace

```mermaid
sequenceDiagram
  participant I as Internet sources (internet-1..3)
  participant V as Victim
  loop each source, one probe per port, 1 s apart
    I->>V: SYN to 23
    V-->>I: RST/ACK, SEQ 0
    I->>V: SYN to 445 and to 3389
    V-->>I: SYN/ACK, then the source closes
  end
```

Nine probes from three external hosts, no payload. Real capture.

### References

- [RFC 1122 section 4.2.3.6: TCP Keep-Alives](https://www.rfc-editor.org/rfc/rfc1122#section-4.2.3.6) — the keep-alive at SND.NXT-1, with or without one garbage octet.
- [RFC 9293 section 3.10.7.1: CLOSED state](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) — a closed port answers a SYN with RST/ACK and SEQ 0.
- [RFC 8305 section 3](https://www.rfc-editor.org/rfc/rfc8305#section-3) — AAAA then A queries for each name.
- [RFC 2606 section 2](https://www.rfc-editor.org/rfc/rfc2606#section-2) — the `.invalid` names used in DNS and HTTP Host headers.
- [Chromium net/socket/tcp_socket_win.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/tcp_socket_win.cc) — the 45 s keep-alive on Windows client sockets.
- [Chromium net/socket/client_socket_pool_manager.cc](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/net/socket/client_socket_pool_manager.cc) — 6 sockets per host.
- [Web Almanac 2024, Page Weight](https://almanac.httparchive.org/en/2024/page-weight) — 71 requests on the median desktop page.
- [Microsoft KB 175523, Winsock TCP Connection Performance to Unused Ports](https://ftp.zx.net.nz/pub/archive/ftp.microsoft.com/MISC/KB/en-us/175/523.HTM) (archived copy) — SYN retries after RST/ACK without backoff.
- [MS-RDPBCGR: Client X.224 Connection Request PDU](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/18a27ef9-6f9a-4501-b000-94b1fe3c2c10) — the RDP connection request and its negotiation.
- [MS-CIFS: Common Internet File System (CIFS) Protocol](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/d416ff7c-c536-406e-a951-4f04b2fd1d2b) — SMB1 Negotiate, Session Setup AndX and Tree Connect AndX.
- [Understanding the Mirai Botnet (USENIX Security 2017)](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis) — Telnet port 23 scanning.
- [CISA: Indicators Associated With WannaCry Ransomware](https://www.cisa.gov/news-events/alerts/2017/05/12/indicators-associated-wannacry-ransomware) — SMB port 445 scanning.
- [CISA AA19-168A: Microsoft Operating Systems BlueKeep Vulnerability](https://www.cisa.gov/news-events/cybersecurity-advisories/aa19-168a) — RDP port 3389 exposure.
- [ZMap options (zopt.ggo.in)](https://github.com/zmap/zmap/blob/main/src/zopt.ggo.in) — one probe per target and port by default.
- [Wireshark User's Guide](https://www.wireshark.org/docs/wsug_html/) — a segment of zero or one byte at SND.NXT-1 is analysed as a keep-alive.
- [Grover et al., Peeking behind the NAT: an empirical study of home networks (IMC 2013)](https://sarthakgrover.github.io/publication/peeking-nat2013.pdf) — about five devices on the median home 2.4 GHz network.
- [RFC 3022 section 2.2: Network Address Port Translation](https://www.rfc-editor.org/rfc/rfc3022#section-2.2) — many inside hosts share one outside address.
- [netfilter/iptables NAT HOWTO](https://www.netfilter.org/documentation/HOWTO/NAT-HOWTO.html) — DNAT and MASQUERADE as `router.sh` uses them.
- [masscan README](https://github.com/robertdavidgraham/masscan/blob/master/README.md) — the default rate of 100 packets/second.
- [ZMap: Fast Internet-Wide Scanning and its Security Applications (USENIX Security 2013)](https://zmap.io/paper.pdf) — scanning at gigabit line speed, 1.4 M packets/second.
- [nginx official image](https://hub.docker.com/_/nginx) — the image whose `nginx.conf` sets `keepalive_timeout 65`.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162", "min": 9, "claim": "3 internet sources each probe SCAN_PORTS=23,445,3389 once"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162", "per": "ip.src", "min": 3, "max": 3, "claim": "one probe per port per source (ZMap default --probes=1)"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162", "distinct": "ip.src", "min": 3, "claim": "3 distinct internet sources"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162", "distinct": "tcp.dstport", "min": 3, "claim": "3 destination ports"},
  {"filter": "tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==23", "min": 3, "claim": "closed port 23 answers each probe with RST/ACK, SEQ=0 (RFC 9293 3.10.7.1)"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==198.51.100.162 && (tcp.srcport==445 || tcp.srcport==3389)", "min": 6, "claim": "the open SMB and RDP ports answer with SYN/ACK"},
  {"filter": "tcp.len > 0 && ip.src==198.51.100.176/28", "max": 0, "claim": "the scanners send no payload"},
  {"filter": "ip.src==198.51.100.163", "max": 0, "claim": "the generator only coordinates and sends nothing"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 44 frames (1..10000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162' matches 9 frame(s), expected 9..∞ [claim: 3 internet sources each probe SCAN_PORTS=23,445,3389 once]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162' matches 9 frame(s) over 3 ip.src value(s), 3..3 per value, expected every value in 3..3 [claim: one probe per port per source (ZMap default --probes=1)]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162' matches 9 frame(s) with 3 distinct ip.src value(s), expected 3..∞ [claim: 3 distinct internet sources]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.176/28 && ip.dst==198.51.100.162' matches 9 frame(s) with 3 distinct tcp.dstport value(s), expected 3..∞ [claim: 3 destination ports]
- PASS 'tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==23' matches 3 frame(s), expected 3..∞ [claim: closed port 23 answers each probe with RST/ACK, SEQ=0 (RFC 9293 3.10.7.1)]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==1 && ip.src==198.51.100.162 && (tcp.srcport==445 || tcp.srcport==3389)' matches 6 frame(s), expected 6..∞ [claim: the open SMB and RDP ports answer with SYN/ACK]
- PASS 'tcp.len > 0 && ip.src==198.51.100.176/28' matches 0 frame(s), expected 0..0 [claim: the scanners send no payload]
- PASS 'ip.src==198.51.100.163' matches 0 frame(s), expected 0..0 [claim: the generator only coordinates and sends nothing]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode internet-scan"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/internet-scan.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 11 checks, PASS"]
  s6["out/internet-scan.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> internet-scan`
- **Environment:** `MODE=internet-scan`, `PCAP=internet-scan`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/internet-scan.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client internet-scan 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home internet-scan 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home internet-scan 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home internet-scan 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home internet-scan 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home internet-scan 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet internet-scan 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet internet-scan 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet internet-scan 198.51.100.162 internet-3` |
| responders | `python:3.12-slim` | `python /lab/benign_noise.py serve 198.51.100.162` (network of `service:victim`) |
| router | built from `router-image/Dockerfile` | `sh /lab/router.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab/tools:local` | `sha256:028317914509` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `python:3.12-slim` | `sha256:5e2bdb1b0d54` | `python@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` | linux/amd64 |
| `cyberlab-benign-noise-router:latest` | `sha256:64ab0db069bb` | built locally (rebuild it from its Dockerfile) | linux/amd64 |
| `nginx:1.27-alpine` | `sha256:65645c7bb6a0` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/amd64 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:d9e853e87e55` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/amd64 |

- **Tools image:** `cyberlab/tools:local` `sha256:028317914509` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.9.3 on linux/x86_64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_noise.py`](../benign_noise.py) | `3b36e2defd771cce…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `b47cdd03f866426a…` | same |
| [`nginx.conf`](../nginx.conf) | `22b2bc25e5ce81cc…` | same |
| [`router.sh`](../router.sh) | `552734a4b15da3dd…` | same |
| [`router-image/Dockerfile`](../router-image/Dockerfile) | `5bdedd0bff910e9b…` | same |

Generator output (last 1 lines of [`internet-scan.generator.log`](internet-scan.generator.log)):

```text
generator: all internet sources finished (internet-scan); the generator sent nothing
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> internet-scan` with the copy as `<lab-dir>`. It regenerates `out/internet-scan.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
