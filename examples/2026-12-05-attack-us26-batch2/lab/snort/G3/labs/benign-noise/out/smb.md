# smb.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T21:02:01Z; regenerate with: cyberlab doc <lab> smb.pcap -->

Benign: 3 internet sources each negotiate SMB1, set up an anonymous session and connect to the IPC$ share on port 445; no Trans or Trans2 request; the generator sends nothing.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-05T21:02:00Z |
| Frames | 42 (ether, pcap) |
| Duration | 1.491761 second (first packet 2026-12-05 21:01:43.444167 UTC) |
| Size | 4746 bytes |
| SHA-256 | `2e02830251ccddf3985b1fb666b384a3fe5c8ba2293cfddb912c525a77de15e0` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.177`** (lab service `internet-1`, `python:3.12-slim`); **Client `198.51.100.178`** (lab service `internet-2`, `python:3.12-slim`); **Client `198.51.100.179`** (lab service `internet-3`, `python:3.12-slim`); **Server `198.51.100.162`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.177<br/>service internet-1<br/>python:3.12-slim"]
    n1["Client<br/>198.51.100.178<br/>service internet-2<br/>python:3.12-slim"]
    n2["Client<br/>198.51.100.179<br/>service internet-3<br/>python:3.12-slim"]
    n3["Server<br/>198.51.100.162<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "8 frames" --> n3
  n1 -- "8 frames" --> n3
  n2 -- "8 frames" --> n3
  n3 -- "6 frames" --> n0
  n3 -- "6 frames" --> n1
  n3 -- "6 frames" --> n2
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.177` | `e6:ac:ae:eb:59:8f` | `internet-1` (`python:3.12-slim`) | 8 | 6 | `Roles:` line in mechanism.md |
| Client | `198.51.100.178` | `ea:f6:7b:2f:cd:09` | `internet-2` (`python:3.12-slim`) | 8 | 6 | `Roles:` line in mechanism.md |
| Client | `198.51.100.179` | `22:25:86:40:80:5a` | `internet-3` (`python:3.12-slim`) | 8 | 6 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `4e:33:60:f6:de:a7` | `victim` (`nginx:1.27-alpine`) | 18 | 24 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.

### Exchange

21 of 42 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.177
  participant p1 as Client<br/>198.51.100.178
  participant p2 as Client<br/>198.51.100.179
  participant p3 as Server<br/>198.51.100.162
  p0->>p3: [1] 0.000 s TCP 56908 → 445 [SYN]
  p0->>p3: [4] 0.000 s SMB Negotiate Protocol Request
  p3-->>p0: [6] 0.000 s SMB Negotiate Protocol Response[Malformed Packet]
  p0->>p3: [8] 0.000 s SMB Session Setup AndX Request, User: anonymous
  p3-->>p0: [9] 0.000 s SMB Session Setup AndX Response
  p0->>p3: [10] 0.000 s SMB Tree Connect AndX Request, Path: \\198.51.100.162\IP…
  p3-->>p0: [11] 0.000 s SMB Tree Connect AndX Response
  p1->>p3: [15] 0.419 s TCP 59154 → 445 [SYN]
  p1->>p3: [18] 0.419 s SMB Negotiate Protocol Request
  p3-->>p1: [20] 0.420 s SMB Negotiate Protocol Response[Malformed Packet]
  p1->>p3: [22] 0.420 s SMB Session Setup AndX Request, User: anonymous
  p3-->>p1: [23] 0.420 s SMB Session Setup AndX Response
  p1->>p3: [24] 0.420 s SMB Tree Connect AndX Request, Path: \\198.51.100.162\IP…
  p3-->>p1: [25] 0.420 s SMB Tree Connect AndX Response
  p2->>p3: [29] 1.491 s TCP 56158 → 445 [SYN]
  p2->>p3: [32] 1.491 s SMB Negotiate Protocol Request
  p3-->>p2: [34] 1.492 s SMB Negotiate Protocol Response[Malformed Packet]
  p2->>p3: [36] 1.492 s SMB Session Setup AndX Request, User: anonymous
  p3-->>p2: [37] 1.492 s SMB Session Setup AndX Response
  p2->>p3: [38] 1.492 s SMB Tree Connect AndX Request, Path: \\198.51.100.162\IP…
  p3-->>p2: [39] 1.492 s SMB Tree Connect AndX Response
  Note over p0,p1: 21 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8", "0.85", "0.9", "0.95", "1", "1.05", "1.1", "1.15", "1.2", "1.25", "1.3", "1.35", "1.4", "1.45"]
  y-axis "frames"
  bar [14, 0, 0, 0, 0, 0, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 24
  "SMB" : 18
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:42 bytes:4050
  ip                                     frames:42 bytes:4050
    tcp                                  frames:42 bytes:4050
      nbss                               frames:18 bytes:2418
        smb                              frames:18 bytes:2418
          _ws.malformed                  frames:3 bytes:453
```

IPv4 conversations (3, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.177       <-> 198.51.100.162             6 602 bytes       8 748 bytes      14 1350 bytes     0.000000000         0.0004
198.51.100.178       <-> 198.51.100.162             6 602 bytes       8 748 bytes      14 1350 bytes     0.419316000         0.0006
198.51.100.179       <-> 198.51.100.162             6 602 bytes       8 748 bytes      14 1350 bytes     1.491219000         0.0005
```

Packets (first 40 of 42) (`tshark -n -r smb.pcap`):

```text
    1   0.000000 198.51.100.177 → 198.51.100.162 TCP 74 56908 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1925479099 TSecr=0 WS=1024
    2   0.000015 198.51.100.162 → 198.51.100.177 TCP 74 445 → 56908 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=762675209 TSecr=1925479099 WS=1024
    3   0.000025 198.51.100.177 → 198.51.100.162 TCP 66 56908 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1925479099 TSecr=762675209
    4   0.000058 198.51.100.177 → 198.51.100.162 SMB 117 Negotiate Protocol Request
    5   0.000061 198.51.100.162 → 198.51.100.177 TCP 66 445 → 56908 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=762675209 TSecr=1925479099
    6   0.000233 198.51.100.162 → 198.51.100.177 SMB 151 Negotiate Protocol Response[Malformed Packet]
    7   0.000254 198.51.100.177 → 198.51.100.162 TCP 66 56908 → 445 [ACK] Seq=52 Ack=86 Win=64512 Len=0 TSval=1925479099 TSecr=762675209
    8   0.000297 198.51.100.177 → 198.51.100.162 SMB 151 Session Setup AndX Request, User: anonymous
    9   0.000318 198.51.100.162 → 198.51.100.177 SMB 129 Session Setup AndX Response
   10   0.000346 198.51.100.177 → 198.51.100.162 SMB 142 Tree Connect AndX Request, Path: \\198.51.100.162\IPC$
   11   0.000358 198.51.100.162 → 198.51.100.177 SMB 116 Tree Connect AndX Response
   12   0.000378 198.51.100.177 → 198.51.100.162 TCP 66 56908 → 445 [FIN, ACK] Seq=213 Ack=199 Win=64512 Len=0 TSval=1925479100 TSecr=762675209
   13   0.000392 198.51.100.162 → 198.51.100.177 TCP 66 445 → 56908 [FIN, ACK] Seq=199 Ack=214 Win=65536 Len=0 TSval=762675210 TSecr=1925479100
   14   0.000401 198.51.100.177 → 198.51.100.162 TCP 66 56908 → 445 [ACK] Seq=214 Ack=200 Win=64512 Len=0 TSval=1925479100 TSecr=762675210
   15   0.419316 198.51.100.178 → 198.51.100.162 TCP 74 59154 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1031743265 TSecr=0 WS=1024
   16   0.419328 198.51.100.162 → 198.51.100.178 TCP 74 445 → 59154 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=3330054071 TSecr=1031743265 WS=1024
   17   0.419338 198.51.100.178 → 198.51.100.162 TCP 66 59154 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=1031743265 TSecr=3330054071
   18   0.419388 198.51.100.178 → 198.51.100.162 SMB 117 Negotiate Protocol Request
   19   0.419391 198.51.100.162 → 198.51.100.178 TCP 66 445 → 59154 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=3330054072 TSecr=1031743266
   20   0.419664 198.51.100.162 → 198.51.100.178 SMB 151 Negotiate Protocol Response[Malformed Packet]
   21   0.419702 198.51.100.178 → 198.51.100.162 TCP 66 59154 → 445 [ACK] Seq=52 Ack=86 Win=64512 Len=0 TSval=1031743266 TSecr=3330054072
   22   0.419767 198.51.100.178 → 198.51.100.162 SMB 151 Session Setup AndX Request, User: anonymous
   23   0.419808 198.51.100.162 → 198.51.100.178 SMB 129 Session Setup AndX Response
   24   0.419839 198.51.100.178 → 198.51.100.162 SMB 142 Tree Connect AndX Request, Path: \\198.51.100.162\IPC$
   25   0.419863 198.51.100.162 → 198.51.100.178 SMB 116 Tree Connect AndX Response
   26   0.419887 198.51.100.178 → 198.51.100.162 TCP 66 59154 → 445 [FIN, ACK] Seq=213 Ack=199 Win=64512 Len=0 TSval=1031743266 TSecr=3330054072
   27   0.419909 198.51.100.162 → 198.51.100.178 TCP 66 445 → 59154 [FIN, ACK] Seq=199 Ack=214 Win=65536 Len=0 TSval=3330054072 TSecr=1031743266
   28   0.419928 198.51.100.178 → 198.51.100.162 TCP 66 59154 → 445 [ACK] Seq=214 Ack=200 Win=64512 Len=0 TSval=1031743266 TSecr=3330054072
   29   1.491219 198.51.100.179 → 198.51.100.162 TCP 74 56158 → 445 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3583835434 TSecr=0 WS=1024
   30   1.491235 198.51.100.162 → 198.51.100.179 TCP 74 445 → 56158 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=2459756857 TSecr=3583835434 WS=1024
   31   1.491244 198.51.100.179 → 198.51.100.162 TCP 66 56158 → 445 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=3583835434 TSecr=2459756857
   32   1.491280 198.51.100.179 → 198.51.100.162 SMB 117 Negotiate Protocol Request
   33   1.491284 198.51.100.162 → 198.51.100.179 TCP 66 445 → 56158 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=2459756857 TSecr=3583835434
   34   1.491551 198.51.100.162 → 198.51.100.179 SMB 151 Negotiate Protocol Response[Malformed Packet]
   35   1.491582 198.51.100.179 → 198.51.100.162 TCP 66 56158 → 445 [ACK] Seq=52 Ack=86 Win=64512 Len=0 TSval=3583835435 TSecr=2459756858
   36   1.491596 198.51.100.179 → 198.51.100.162 SMB 151 Session Setup AndX Request, User: anonymous
   37   1.491623 198.51.100.162 → 198.51.100.179 SMB 129 Session Setup AndX Response
   38   1.491647 198.51.100.179 → 198.51.100.162 SMB 142 Tree Connect AndX Request, Path: \\198.51.100.162\IPC$
   39   1.491667 198.51.100.162 → 198.51.100.179 SMB 116 Tree Connect AndX Response
   40   1.491710 198.51.100.179 → 198.51.100.162 TCP 66 56158 → 445 [FIN, ACK] Seq=213 Ack=199 Win=64512 Len=0 TSval=3583835435 TSecr=2459756858
… 2 more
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
  participant V as Victim SMB responder
  loop each of 3 sources, 0.7 s apart
    I->>V: SMB1 Negotiate, NT LM 0.12
    V-->>I: Negotiate response
    I->>V: anonymous Session Setup AndX
    V-->>I: Session Setup response
    I->>V: Tree Connect AndX to IPC$
    V-->>I: Tree Connect response
  end
```

Connection set-up only ([MS-CIFS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cifs/d416ff7c-c536-406e-a951-4f04b2fd1d2b) Negotiate, Session Setup AndX, Tree Connect AndX): no Trans or Trans2 request, so no MS17-010 check and no exploit bytes (`references/safety.md` rule 2). Real capture.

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
  {"filter": "smb.cmd==0x72 && smb.flags.response==0 && ip.src==198.51.100.176/28", "min": 3, "claim": "each internet source sends an SMB Negotiate ([MS-CIFS] 2.2.4.52)"},
  {"filter": "smb.cmd==0x72 && smb.flags.response==0 && ip.src==198.51.100.176/28", "distinct": "ip.src", "min": 3, "claim": "3 distinct internet sources"},
  {"filter": "smb.cmd==0x73 && smb.flags.response==1 && ip.src==198.51.100.162", "min": 3, "claim": "the anonymous Session Setup is accepted"},
  {"filter": "smb.cmd==0x75 && smb.flags.response==0 && smb.path contains \"IPC$\"", "min": 3, "claim": "each source connects to the IPC$ share ([MS-CIFS] 2.2.4.55)"},
  {"filter": "smb.cmd==0x75 && smb.flags.response==1 && ip.src==198.51.100.162", "min": 3, "claim": "the victim answers each Tree Connect"},
  {"filter": "smb.cmd==0x25 || smb.cmd==0x32", "max": 0, "claim": "no Trans or Trans2 request: probe bytes only, no MS17-010 check or exploit (safety rule 2)"},
  {"filter": "ip.src==198.51.100.163", "max": 0, "claim": "the generator only coordinates and sends nothing"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 42 frames (1..10000)
- PASS 'smb.cmd==0x72 && smb.flags.response==0 && ip.src==198.51.100.176/28' matches 3 frame(s), expected 3..∞ [claim: each internet source sends an SMB Negotiate ([MS-CIFS] 2.2.4.52)]
- PASS 'smb.cmd==0x72 && smb.flags.response==0 && ip.src==198.51.100.176/28' matches 3 frame(s) with 3 distinct ip.src value(s), expected 3..∞ [claim: 3 distinct internet sources]
- PASS 'smb.cmd==0x73 && smb.flags.response==1 && ip.src==198.51.100.162' matches 3 frame(s), expected 3..∞ [claim: the anonymous Session Setup is accepted]
- PASS 'smb.cmd==0x75 && smb.flags.response==0 && smb.path contains "IPC$"' matches 3 frame(s), expected 3..∞ [claim: each source connects to the IPC$ share ([MS-CIFS] 2.2.4.55)]
- PASS 'smb.cmd==0x75 && smb.flags.response==1 && ip.src==198.51.100.162' matches 3 frame(s), expected 3..∞ [claim: the victim answers each Tree Connect]
- PASS 'smb.cmd==0x25 || smb.cmd==0x32' matches 0 frame(s), expected 0..0 [claim: no Trans or Trans2 request: probe bytes only, no MS17-010 check or exploit (safety rule 2)]
- PASS 'ip.src==198.51.100.163' matches 0 frame(s), expected 0..0 [claim: the generator only coordinates and sends nothing]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode smb"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/smb.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 10 checks, PASS"]
  s6["out/smb.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> smb`
- **Environment:** `MODE=smb`, `PCAP=smb`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/smb.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client smb 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home smb 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home smb 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home smb 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home smb 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home smb 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet smb 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet smb 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet smb 198.51.100.162 internet-3` |
| responders | `python:3.12-slim` | `python /lab/benign_noise.py serve 198.51.100.162` (network of `service:victim`) |
| router | built from `router-image/Dockerfile` | `sh /lab/router.sh` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-benign-noise-router:latest` | `sha256:2dac50d03f83` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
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
| [`docker-compose.yml`](../docker-compose.yml) | `b47cdd03f866426a…` | same |
| [`nginx.conf`](../nginx.conf) | `22b2bc25e5ce81cc…` | same |
| [`router.sh`](../router.sh) | `552734a4b15da3dd…` | same |
| [`router-image/Dockerfile`](../router-image/Dockerfile) | `5bdedd0bff910e9b…` | same |

Generator output (last 1 lines of [`smb.generator.log`](smb.generator.log)):

```text
generator: all internet sources finished (smb); the generator sent nothing
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> smb` with the copy as `<lab-dir>`. It regenerates `out/smb.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
