# win-keepalive.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:38:28Z; regenerate with: cyberlab doc <lab> win-keepalive.pcap -->

Benign: the workstation (generator) loads a page over a pool of 6 HTTP connections, leaves them idle, and after 45 s each connection sends a Windows-style keep-alive with one garbage octet 0x00 at SND.NXT-1, which the server acknowledges; nginx then closes the idle connections.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:38:26Z |
| Frames | 72 (ether, pcap) |
| Duration | 65.066244 seconds (first packet 2026-12-05 20:37:06.823712 UTC) |
| Size | 7892 bytes |
| SHA-256 | `f1f71b3217f70b5a63c8ce5c93f81037ba180b29f8401c15c9e6996dbbd8b7cb` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.163`** (lab service `generator`, `python:3.12-slim`) talks to **Server `198.51.100.162`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.163<br/>service generator<br/>python:3.12-slim"]
    n1["Server<br/>198.51.100.162<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "36 frames" --> n1
  n1 -- "36 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `66:e0:2e:a0:84:9d` | `generator` (`python:3.12-slim`) | 36 | 36 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `1e:8c:cb:4e:83:69` | `victim` (`nginx:1.27-alpine`) | 36 | 36 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.

### Exchange

24 of 72 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 33580 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [8] 0.000 s TCP 33586 → 80 [SYN]
  p0->>p1: [11] 0.000 s HTTP GET /static/asset-01.js HTTP/1.1
  p1-->>p0: [13] 0.000 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [15] 0.001 s TCP 33594 → 80 [SYN]
  p0->>p1: [18] 0.001 s HTTP GET /static/asset-02.js HTTP/1.1
  p1-->>p0: [20] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [22] 0.001 s TCP 33600 → 80 [SYN]
  p0->>p1: [25] 0.001 s HTTP GET /static/asset-03.js HTTP/1.1
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [29] 0.001 s TCP 33612 → 80 [SYN]
  p0->>p1: [32] 0.001 s HTTP GET /static/asset-04.js HTTP/1.1
  p1-->>p0: [34] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [36] 0.001 s TCP 33622 → 80 [SYN]
  p0->>p1: [39] 0.001 s HTTP GET /static/asset-05.js HTTP/1.1
  p1-->>p0: [41] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [43] 45.002 s TCP [TCP Keep-Alive] 33580 → 80 [ACK]
  p0->>p1: [45] 45.002 s TCP [TCP Keep-Alive] 33586 → 80 [ACK]
  p0->>p1: [47] 45.002 s TCP [TCP Keep-Alive] 33594 → 80 [ACK]
  p0->>p1: [49] 45.002 s TCP [TCP Keep-Alive] 33600 → 80 [ACK]
  p0->>p1: [51] 45.002 s TCP [TCP Keep-Alive] 33612 → 80 [ACK]
  p0->>p1: [53] 45.002 s TCP [TCP Keep-Alive] 33622 → 80 [ACK]
  Note over p0,p1: 48 more frame(s) not drawn, 48 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60", "65"]
  y-axis "frames"
  bar [42, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 18]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 60
  "HTTP" : 12
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:72 bytes:6716
  ip                                     frames:72 bytes:6716
    tcp                                  frames:72 bytes:6716
      http                               frames:12 bytes:2582
        data                             frames:1 bytes:230
        media                            frames:5 bytes:1140
      data                               frames:6 bytes:402
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            36 3470 bytes      36 3246 bytes      72 6716 bytes     0.000000000        65.0662
```

Packets (first 40 of 72) (`tshark -n -r win-keepalive.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 TCP 74 33580 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687647 TSecr=0 WS=1024
    2   0.000026 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33580 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232095 TSecr=2725687647 WS=1024
    3   0.000045 198.51.100.163 → 198.51.100.162 TCP 66 33580 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
    4   0.000159 198.51.100.163 → 198.51.100.162 HTTP 187 GET / HTTP/1.1 
    5   0.000171 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33580 [ACK] Seq=1 Ack=122 Win=65536 Len=0 TSval=907232095 TSecr=2725687647
    6   0.000222 198.51.100.162 → 198.51.100.163 HTTP 230 HTTP/1.1 200 OK 
    7   0.000247 198.51.100.163 → 198.51.100.162 TCP 66 33580 → 80 [ACK] Seq=122 Ack=165 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
    8   0.000340 198.51.100.163 → 198.51.100.162 TCP 74 33586 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687647 TSecr=0 WS=1024
    9   0.000353 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33586 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232095 TSecr=2725687647 WS=1024
   10   0.000366 198.51.100.163 → 198.51.100.162 TCP 66 33586 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
   11   0.000431 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-01.js HTTP/1.1 
   12   0.000440 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33586 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=907232095 TSecr=2725687647
   13   0.000471 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   14   0.000480 198.51.100.163 → 198.51.100.162 TCP 66 33586 → 80 [ACK] Seq=140 Ack=163 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
   15   0.000547 198.51.100.163 → 198.51.100.162 TCP 74 33594 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687647 TSecr=0 WS=1024
   16   0.000558 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33594 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232095 TSecr=2725687647 WS=1024
   17   0.000572 198.51.100.163 → 198.51.100.162 TCP 66 33594 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
   18   0.000634 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-02.js HTTP/1.1 
   19   0.000640 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33594 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=907232095 TSecr=2725687647
   20   0.000664 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   21   0.000672 198.51.100.163 → 198.51.100.162 TCP 66 33594 → 80 [ACK] Seq=140 Ack=163 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
   22   0.000740 198.51.100.163 → 198.51.100.162 TCP 74 33600 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687647 TSecr=0 WS=1024
   23   0.000751 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33600 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232095 TSecr=2725687647 WS=1024
   24   0.000763 198.51.100.163 → 198.51.100.162 TCP 66 33600 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687647 TSecr=907232095
   25   0.000785 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-03.js HTTP/1.1 
   26   0.000788 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33600 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=907232095 TSecr=2725687647
   27   0.000840 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   28   0.000846 198.51.100.163 → 198.51.100.162 TCP 66 33600 → 80 [ACK] Seq=140 Ack=163 Win=64512 Len=0 TSval=2725687648 TSecr=907232096
   29   0.000967 198.51.100.163 → 198.51.100.162 TCP 74 33612 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687648 TSecr=0 WS=1024
   30   0.000981 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33612 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232096 TSecr=2725687648 WS=1024
   31   0.000997 198.51.100.163 → 198.51.100.162 TCP 66 33612 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687648 TSecr=907232096
   32   0.001022 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-04.js HTTP/1.1 
   33   0.001026 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33612 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=907232096 TSecr=2725687648
   34   0.001094 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   35   0.001118 198.51.100.163 → 198.51.100.162 TCP 66 33612 → 80 [ACK] Seq=140 Ack=163 Win=64512 Len=0 TSval=2725687648 TSecr=907232096
   36   0.001180 198.51.100.163 → 198.51.100.162 TCP 74 33622 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2725687648 TSecr=0 WS=1024
   37   0.001191 198.51.100.162 → 198.51.100.163 TCP 74 80 → 33622 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=907232096 TSecr=2725687648 WS=1024
   38   0.001202 198.51.100.163 → 198.51.100.162 TCP 66 33622 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2725687648 TSecr=907232096
   39   0.001245 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-05.js HTTP/1.1 
   40   0.001255 198.51.100.162 → 198.51.100.163 TCP 66 80 → 33622 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=907232096 TSecr=2725687648
… 32 more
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
  participant W as Workstation (generator)
  participant V as Server (nginx)
  loop 6 pooled connections
    W->>V: SYN, GET, HTTP 200 on a keep-alive connection
  end
  Note over W,V: 45 s idle
  loop each of the 6 connections, within 2 s
    W->>V: keep-alive, 1 byte 0x00 at SND.NXT-1
    V-->>W: ACK
  end
  Note over W,V: 65 s after its request nginx closes each idle connection
  V->>W: FIN on each connection
```

The probe repeats an already acknowledged byte, so the server answers with a plain ACK and the connection carries on. A rule that counts non-HTTP, non-TLS data to a web port per source sees 6 one-byte segments within 2 s from one host. The expectations check the one garbage octet, the absence of empty Linux-style probes, the server's ACK of every probe and the 45 s of idle time before the first one. Real capture.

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
  {"filter": "http.request && ip.src==198.51.100.163 && tcp.dstport==80", "min": 6, "claim": "the workstation fills a browser pool of POOL_CONNECTIONS=6 HTTP connections to port 80, one request each"},
  {"filter": "tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80", "min": 6, "claim": "Windows-style keep-alive: one garbage octet 0x00 at SND.NXT-1 (RFC 1122 4.2.3.6) on each idle connection"},
  {"filter": "tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80", "distinct": "tcp.stream", "min": 6, "claim": "every one of the 6 pooled connections sends its own probe"},
  {"filter": "tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80 && frame.time_relative < 44", "max": 0, "claim": "no probe in the first 44 s: each connection idles KEEPALIVE_SECONDS=45 before its probe (Chromium on Windows)"},
  {"filter": "tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80", "window": 2, "min": 6, "claim": "the pooled connections went idle together, so their probes leave within 2 s of each other"},
  {"filter": "tcp.analysis.keep_alive && tcp.len==0 && ip.src==198.51.100.163", "max": 0, "claim": "no empty Linux-style probe: every probe carries the one garbage octet"},
  {"filter": "tcp.analysis.keep_alive_ack && ip.src==198.51.100.162 && tcp.srcport==80", "min": 6, "claim": "the server acknowledges each probe, so the probes were accepted on live connections"},
  {"filter": "tcp.flags.fin==1 && ip.src==198.51.100.162 && tcp.srcport==80", "min": 6, "claim": "nginx closes each idle connection at its keepalive_timeout (65 s in the image)"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 72 frames (1..10000)
- PASS 'http.request && ip.src==198.51.100.163 && tcp.dstport==80' matches 6 frame(s), expected 6..∞ [claim: the workstation fills a browser pool of POOL_CONNECTIONS=6 HTTP connections to port 80, one request each]
- PASS 'tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80' matches 6 frame(s), expected 6..∞ [claim: Windows-style keep-alive: one garbage octet 0x00 at SND.NXT-1 (RFC 1122 4.2.3.6) on each idle connection]
- PASS 'tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80' matches 6 frame(s) with 6 distinct tcp.stream value(s), expected 6..∞ [claim: every one of the 6 pooled connections sends its own probe]
- PASS 'tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80 && frame.time_relative < 44' matches 0 frame(s), expected 0..0 [claim: no probe in the first 44 s: each connection idles KEEPALIVE_SECONDS=45 before its probe (Chromium on Windows)]
- PASS 'tcp.analysis.keep_alive && tcp.len==1 && tcp.payload==00 && ip.src==198.51.100.163 && tcp.dstport==80' matches 6 frame(s), at most 6 in any 2 s window, expected 6..∞ in 2 s [claim: the pooled connections went idle together, so their probes leave within 2 s of each other]
- PASS 'tcp.analysis.keep_alive && tcp.len==0 && ip.src==198.51.100.163' matches 0 frame(s), expected 0..0 [claim: no empty Linux-style probe: every probe carries the one garbage octet]
- PASS 'tcp.analysis.keep_alive_ack && ip.src==198.51.100.162 && tcp.srcport==80' matches 6 frame(s), expected 6..∞ [claim: the server acknowledges each probe, so the probes were accepted on live connections]
- PASS 'tcp.flags.fin==1 && ip.src==198.51.100.162 && tcp.srcport==80' matches 6 frame(s), expected 6..∞ [claim: nginx closes each idle connection at its keepalive_timeout (65 s in the image)]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode win-keepalive"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/win-keepalive.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 11 checks, PASS"]
  s6["out/win-keepalive.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> win-keepalive`
- **Environment:** `MODE=win-keepalive`, `PCAP=win-keepalive`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/win-keepalive.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client win-keepalive 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home win-keepalive 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home win-keepalive 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home win-keepalive 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home win-keepalive 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home win-keepalive 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet win-keepalive 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet win-keepalive 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet win-keepalive 198.51.100.162 internet-3` |
| responders | `python:3.12-slim` | `python /lab/benign_noise.py serve 198.51.100.162` (network of `service:victim`) |
| router | built from `router-image/Dockerfile` | `sh /lab/router.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-g1suri-benign-noise-router:latest` | `sha256:33f5188c1639` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `python:3.12-slim` | `sha256:ff710677e697` | `python@sha256:aa943ce411423c7582288f18707ff66eddcbaeb510502d747a72aeb34f30d159` | linux/arm64/v8 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:ab3fe4defd29` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:local` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_noise.py`](../benign_noise.py) | `3b36e2defd771cce…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `4c43bc0e54c9c860…` | same |
| [`nginx.conf`](../nginx.conf) | `22b2bc25e5ce81cc…` | same |
| [`router.sh`](../router.sh) | `552734a4b15da3dd…` | same |
| [`router-image/Dockerfile`](../router-image/Dockerfile) | `5bdedd0bff910e9b…` | same |

Generator output (last 3 lines of [`win-keepalive.generator.log`](win-keepalive.generator.log)):

```text
generator: 6 pooled HTTP connection(s) idle; keep-alive after 45 s
generator: sent 6 one-byte keep-alive probe(s)
generator: the server closed all 6 idle connection(s)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> win-keepalive` with the copy as `<lab-dir>`. It regenerates `out/win-keepalive.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
