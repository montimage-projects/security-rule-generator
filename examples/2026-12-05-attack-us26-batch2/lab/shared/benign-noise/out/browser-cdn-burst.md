# browser-cdn-burst.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T23:55:09Z; regenerate with: cyberlab doc <lab> browser-cdn-burst.pcap -->

Benign: one page load of 71 HTTP GETs over exactly 6 persistent connections to one host, every request answered with HTTP 200.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:55:07Z |
| Frames | 190 (ether, pcap) |
| Duration | 0.003068 seconds (first packet 2026-12-05 23:54:51.906185 UTC) |
| Size | 36452 bytes |
| SHA-256 | `78de9bf19e0254c249b2d4a4a59ce0199fdd4c160e2003d891eb6acf89bbab0c` |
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
  n0 -- "101 frames" --> n1
  n1 -- "89 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `66:ed:df:d9:82:ce` | `generator` (`python:3.12-slim`) | 101 | 89 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `aa:5a:d7:ad:d0:c5` | `victim` (`nginx:1.27-alpine`) | 89 | 101 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.

### Exchange

30 of 190 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 50688 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET / HTTP/1.1
  p1-->>p0: [6] 0.000 s HTTP HTTP/1.1 200 OK
  p0->>p1: [8] 0.000 s TCP 50704 → 80 [SYN]
  p0->>p1: [11] 0.000 s TCP 50706 → 80 [SYN]
  p0->>p1: [14] 0.000 s TCP 50712 → 80 [SYN]
  p0->>p1: [17] 0.000 s TCP 50724 → 80 [SYN]
  p0->>p1: [20] 0.000 s TCP 50726 → 80 [SYN]
  p0->>p1: [23] 0.000 s HTTP GET /static/asset-01.css HTTP/1.1
  p1-->>p0: [24] 0.001 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [25] 0.001 s HTTP GET /static/asset-02.png HTTP/1.1
  p1-->>p0: [27] 0.001 s HTTP HTTP/1.1 200 OK  (image/png)
  p0->>p1: [29] 0.001 s HTTP GET /static/asset-03.woff2 HTTP/1.1
  p0->>p1: [30] 0.001 s HTTP GET /static/asset-08.js HTTP/1.1
  p1-->>p0: [32] 0.001 s HTTP HTTP/1.1 200 OK  (font/woff2)
  p1-->>p0: [34] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [35] 0.001 s HTTP GET /static/asset-04.js HTTP/1.1
  p0->>p1: [37] 0.001 s HTTP GET /static/asset-14.png HTTP/1.1
  p1-->>p0: [38] 0.001 s HTTP HTTP/1.1 200 OK  (image/png)
  p1-->>p0: [39] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [40] 0.001 s HTTP GET /static/asset-05.css HTTP/1.1
  p1-->>p0: [43] 0.001 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [45] 0.001 s HTTP GET /static/asset-06.png HTTP/1.1
  p0->>p1: [47] 0.001 s HTTP GET /static/asset-20.js HTTP/1.1
  p1-->>p0: [48] 0.001 s HTTP HTTP/1.1 200 OK  (application/javascript)
  p0->>p1: [49] 0.001 s HTTP GET /static/asset-07.woff2 HTTP/1.1
  p0->>p1: [50] 0.001 s HTTP GET /static/asset-09.css HTTP/1.1
  p1-->>p0: [51] 0.001 s HTTP HTTP/1.1 200 OK  (text/css)
  p0->>p1: [52] 0.001 s HTTP GET /static/asset-11.woff2 HTTP/1.1
  p1-->>p0: [53] 0.001 s HTTP HTTP/1.1 200 OK  (image/png)
  Note over p0,p1: 160 more frame(s) not drawn, 42 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003"]
  y-axis "frames"
  bar [42, 70, 73, 5]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "HTTP" : 142
  "TCP" : 48
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:190 bytes:33388
  ip                                     frames:190 bytes:33388
    tcp                                  frames:190 bytes:33388
      http                               frames:142 bytes:30124
        data                             frames:1 bytes:230
        data-text-lines                  frames:18 bytes:3852
        media                            frames:52 bytes:11418
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            89 16 kB         101 16 kB         190 33 kB         0.000000000         0.0031
```

Packets (first 40 of 190) (`tshark -n -r browser-cdn-burst.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 TCP 74 50688 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
    2   0.000018 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50688 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
    3   0.000029 198.51.100.163 → 198.51.100.162 TCP 66 50688 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
    4   0.000062 198.51.100.163 → 198.51.100.162 HTTP 187 GET / HTTP/1.1 
    5   0.000066 198.51.100.162 → 198.51.100.163 TCP 66 80 → 50688 [ACK] Seq=1 Ack=122 Win=65536 Len=0 TSval=919097177 TSecr=2737552729
    6   0.000155 198.51.100.162 → 198.51.100.163 HTTP 230 HTTP/1.1 200 OK 
    7   0.000172 198.51.100.163 → 198.51.100.162 TCP 66 50688 → 80 [ACK] Seq=122 Ack=165 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
    8   0.000207 198.51.100.163 → 198.51.100.162 TCP 74 50704 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
    9   0.000212 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50704 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
   10   0.000216 198.51.100.163 → 198.51.100.162 TCP 66 50704 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
   11   0.000232 198.51.100.163 → 198.51.100.162 TCP 74 50706 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
   12   0.000236 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50706 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
   13   0.000239 198.51.100.163 → 198.51.100.162 TCP 66 50706 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
   14   0.000253 198.51.100.163 → 198.51.100.162 TCP 74 50712 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
   15   0.000257 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50712 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
   16   0.000260 198.51.100.163 → 198.51.100.162 TCP 66 50712 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
   17   0.000273 198.51.100.163 → 198.51.100.162 TCP 74 50724 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
   18   0.000278 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50724 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
   19   0.000281 198.51.100.163 → 198.51.100.162 TCP 66 50724 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
   20   0.000295 198.51.100.163 → 198.51.100.162 TCP 74 50726 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2737552729 TSecr=0 WS=1024
   21   0.000298 198.51.100.162 → 198.51.100.163 TCP 74 80 → 50726 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=919097177 TSecr=2737552729 WS=1024
   22   0.000300 198.51.100.163 → 198.51.100.162 TCP 66 50726 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2737552729 TSecr=919097177
   23   0.000462 198.51.100.163 → 198.51.100.162 HTTP 206 GET /static/asset-01.css HTTP/1.1 
   24   0.000548 198.51.100.162 → 198.51.100.163 HTTP 214 HTTP/1.1 200 OK  (text/css)
   25   0.000681 198.51.100.163 → 198.51.100.162 HTTP 206 GET /static/asset-02.png HTTP/1.1 
   26   0.000697 198.51.100.162 → 198.51.100.163 TCP 66 80 → 50704 [ACK] Seq=1 Ack=141 Win=65536 Len=0 TSval=919097178 TSecr=2737552730
   27   0.000748 198.51.100.162 → 198.51.100.163 HTTP 215 HTTP/1.1 200 OK  (image/png)
   28   0.000784 198.51.100.163 → 198.51.100.162 TCP 66 50704 → 80 [ACK] Seq=141 Ack=150 Win=64512 Len=0 TSval=2737552730 TSecr=919097178
   29   0.000811 198.51.100.163 → 198.51.100.162 HTTP 208 GET /static/asset-03.woff2 HTTP/1.1 
   30   0.000820 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-08.js HTTP/1.1 
   31   0.000829 198.51.100.162 → 198.51.100.163 TCP 66 80 → 50706 [ACK] Seq=1 Ack=143 Win=65536 Len=0 TSval=919097178 TSecr=2737552730
   32   0.000837 198.51.100.162 → 198.51.100.163 HTTP 216 HTTP/1.1 200 OK  (font/woff2)
   33   0.000846 198.51.100.163 → 198.51.100.162 TCP 66 50706 → 80 [ACK] Seq=143 Ack=151 Win=64512 Len=0 TSval=2737552730 TSecr=919097178
   34   0.000846 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   35   0.000885 198.51.100.163 → 198.51.100.162 HTTP 205 GET /static/asset-04.js HTTP/1.1 
   36   0.000903 198.51.100.162 → 198.51.100.163 TCP 66 80 → 50712 [ACK] Seq=1 Ack=140 Win=65536 Len=0 TSval=919097178 TSecr=2737552730
   37   0.000906 198.51.100.163 → 198.51.100.162 HTTP 206 GET /static/asset-14.png HTTP/1.1 
   38   0.000915 198.51.100.162 → 198.51.100.163 HTTP 215 HTTP/1.1 200 OK  (image/png)
   39   0.000962 198.51.100.162 → 198.51.100.163 HTTP 228 HTTP/1.1 200 OK  (application/javascript)
   40   0.000975 198.51.100.163 → 198.51.100.162 HTTP 206 GET /static/asset-05.css HTTP/1.1
… 150 more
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
  participant W as Browser (generator)
  participant V as Edge server (nginx)
  W->>V: SYN, GET the page
  V-->>W: HTTP 200
  W->>V: 5 more SYNs, the pool reaches 6 connections
  loop 70 subresources over the 6 persistent connections
    W->>V: GET asset
    V-->>W: HTTP 200
  end
```

One page load: 71 requests, exactly 6 connections, every request answered with HTTP 200. Real capture.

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
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.163 && tcp.dstport==80", "min": 6, "max": 6, "claim": "the page load opens exactly POOL_CONNECTIONS=6 connections to the host (Chromium per-host pool)"},
  {"filter": "http.request && ip.src==198.51.100.163", "min": 71, "claim": "PAGE_REQUESTS=71 GETs, the HTTP Archive 2024 desktop median page"},
  {"filter": "http.request && ip.src==198.51.100.163", "distinct": "tcp.stream", "min": 6, "max": 6, "claim": "the requests reuse the 6 persistent connections (HTTP/1.1 keep-alive)"},
  {"filter": "http.response.code==200 && ip.src==198.51.100.162", "min": 71, "claim": "the server answers every request with HTTP 200"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 190 frames (1..10000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.163 && tcp.dstport==80' matches 6 frame(s), expected 6..6 [claim: the page load opens exactly POOL_CONNECTIONS=6 connections to the host (Chromium per-host pool)]
- PASS 'http.request && ip.src==198.51.100.163' matches 71 frame(s), expected 71..∞ [claim: PAGE_REQUESTS=71 GETs, the HTTP Archive 2024 desktop median page]
- PASS 'http.request && ip.src==198.51.100.163' matches 71 frame(s) with 6 distinct tcp.stream value(s), expected 6..6 [claim: the requests reuse the 6 persistent connections (HTTP/1.1 keep-alive)]
- PASS 'http.response.code==200 && ip.src==198.51.100.162' matches 71 frame(s), expected 71..∞ [claim: the server answers every request with HTTP 200]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode browser-cdn-burst"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/browser-cdn-burst.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 7 checks, PASS"]
  s6["out/browser-cdn-burst.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> browser-cdn-burst`
- **Environment:** `MODE=browser-cdn-burst`, `PCAP=browser-cdn-burst`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/browser-cdn-burst.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client browser-cdn-burst 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home browser-cdn-burst 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home browser-cdn-burst 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home browser-cdn-burst 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home browser-cdn-burst 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home browser-cdn-burst 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet browser-cdn-burst 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet browser-cdn-burst 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet browser-cdn-burst 198.51.100.162 internet-3` |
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

Generator output (last 1 lines of [`browser-cdn-burst.generator.log`](browser-cdn-burst.generator.log)):

```text
generator: page load of 71 request(s) over 6 connection(s)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> browser-cdn-burst` with the copy as `<lab-dir>`. It regenerates `out/browser-cdn-burst.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
