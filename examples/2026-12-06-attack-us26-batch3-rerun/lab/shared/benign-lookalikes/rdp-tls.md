# rdp-tls.pcap

<!-- Written by cyberlab 1.9.0 on 2026-12-06T12:34:50Z; regenerate with: cyberlab doc <lab> rdp-tls.pcap -->

Benign: the workstation connects to the victim's xrdp by address with rdesktop: X.224 Connection Request with an mstshash cookie and a Negotiation Request, Connection Confirm, then a TLS 1.2 handshake whose ClientHello has no server_name and whose server Certificate has no subjectAltName (cleartext ClientHello, ServerHello and Certificate fields), then encrypted RDP until the client closes at the login screen after 8 s. Third-pass variant (issue #77).

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `us26-improve-labs-benign` |
| Origin | **lab capture** |
| Created | 2026-12-06T12:24:43Z |
| Frames | 70 (ether, pcap) |
| Duration | 7.874884 seconds (first packet 2026-12-06 12:24:20.273345 UTC) |
| Size | 35092 bytes |
| SHA-256 | `a049bfbd09f0c7cd7ff4b3335586da89f527e0ac7ad54789cc40239b561f0406` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 (document written by 1.9.0) |

## Who is who

**Client `198.51.100.163`** (lab service `generator`, built from `generator-image/`) talks to **Server `198.51.100.162`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.163<br/>service generator<br/>built from generator-image/"]
    n1["Server<br/>198.51.100.162<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "35 frames" --> n1
  n1 -- "35 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `8e:a1:e4:ea:20:19` | `generator` (built from `generator-image/`) | 35 | 35 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `1e:aa:94:5a:1f:64` | `victim` (`nginx:1.27-alpine`) | 35 | 35 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). For the third-pass real-tool variants (issue #77), real servers and clients pinned by version (BIND 9.18, xrdp 0.9.21, nginx 1.22, dig, rdesktop 1.9.0, curl 7.88) with defaults from the Route 53 multivalue answer and Elastic Load Balancing DNS documentation, RFC 6066 section 3 and nginx's mime types; TLS is pinned to 1.2 and every TLS claim uses cleartext ClientHello, ServerHello and Certificate fields or record headers (safety rule 5). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389; RDP with TLS 1.2 security over TCP 3389 (rdp-tls); TLS 1.2 over TCP 8443 (tls-nosni).
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, HTTPS retries from several devices behind one home NAT router, and (real-tool scenarios, issue #77) CDN-style DNS answers with several short-TTL A records, RDP over TLS without SNI, SNI-less TLS to an appliance with a self-signed certificate, and plain-HTTP executable downloads, all against one victim on an internal TEST-NET Docker network.
- **Requested:** 2026-12-06: dns-cdn, rdp-tls, tls-nosni and http-exe-download, third-pass real-tool variants designed after the US26 batch-3 false-positive measurements (issue #77); services are gated by compose profiles so a real-tool mode starts 4 containers; the first-pass services, traffic and defaults are unchanged (the generator image now adds dig, rdesktop, Xvfb and curl on the same Python 3.12)

### Exchange

30 of 70 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 40060 → 3389 [SYN]
  p0->>p1: [4] 0.000 s RDP Cookie: mstshash=Administrator, Negotiate Request
  p1-->>p0: [6] 0.007 s RDP Negotiate Response
  p0->>p1: [8] 0.017 s TLSv1 Client Hello
  p1-->>p0: [9] 0.019 s TLSv1.2 Server Hello, Certificate, Server Key Exchange, S…
  p0->>p1: [10] 0.023 s TLSv1.2 Client Key Exchange, Change Cipher Spec, Encrypt…
  p1-->>p0: [11] 0.023 s TLSv1.2 New Session Ticket, Change Cipher Spec, Encrypte…
  p0->>p1: [12] 0.023 s TLSv1.2 Application Data
  p1-->>p0: [13] 0.026 s TLSv1.2 Application Data
  p0->>p1: [14] 0.026 s TLSv1.2 Application Data
  p0->>p1: [15] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [17] 0.026 s TLSv1.2 Application Data
  p0->>p1: [18] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [19] 0.026 s TLSv1.2 Application Data
  p0->>p1: [20] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [21] 0.026 s TLSv1.2 Application Data
  p0->>p1: [22] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [23] 0.026 s TLSv1.2 Application Data
  p0->>p1: [24] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [25] 0.026 s TLSv1.2 Application Data
  p0->>p1: [26] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [27] 0.026 s TLSv1.2 Application Data
  p0->>p1: [28] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [29] 0.026 s TLSv1.2 Application Data
  p0->>p1: [30] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [31] 0.026 s TLSv1.2 Application Data
  p0->>p1: [32] 0.026 s TLSv1.2 Application Data
  p1-->>p0: [33] 0.037 s TLSv1.2 Application Data
  p0->>p1: [34] 0.037 s TLSv1.2 Application Data
  p1-->>p0: [35] 0.037 s TLSv1.2 Application Data
  Note over p0,p1: 40 more frame(s) not drawn, 16 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6", "6.5", "7", "7.5"]
  y-axis "frames"
  bar [67, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TLSv1.2" : 47
  "TCP" : 20
  "RDP" : 2
  "TLSv1" : 1
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:70 bytes:33948
  ip                                     frames:70 bytes:33948
    tcp                                  frames:70 bytes:33948
      tpkt                               frames:2 bytes:202
        cotp                             frames:2 bytes:202
          rdp                            frames:2 bytes:202
      tls                                frames:49 bytes:25248
        tcp.segments                     frames:1 bytes:1874
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            35 28 kB          35 5331 bytes      70 33 kB         0.000000000         7.8749
```

Packets (first 40 of 70) (`tshark -n -r rdp-tls.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 TCP 74 40060 → 3389 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782521096 TSecr=0 WS=1024
    2   0.000023 198.51.100.162 → 198.51.100.163 TCP 74 3389 → 40060 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964065544 TSecr=2782521096 WS=1024
    3   0.000045 198.51.100.163 → 198.51.100.162 TCP 66 40060 → 3389 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782521096 TSecr=964065544
    4   0.000089 198.51.100.163 → 198.51.100.162 RDP 117 Cookie: mstshash=Administrator, Negotiate Request
    5   0.000092 198.51.100.162 → 198.51.100.163 TCP 66 3389 → 40060 [ACK] Seq=1 Ack=52 Win=65536 Len=0 TSval=964065544 TSecr=2782521096
    6   0.007047 198.51.100.162 → 198.51.100.163 RDP 85 Negotiate Response
    7   0.007092 198.51.100.163 → 198.51.100.162 TCP 66 40060 → 3389 [ACK] Seq=52 Ack=20 Win=64512 Len=0 TSval=2782521103 TSecr=964065551
    8   0.016678 198.51.100.163 → 198.51.100.162 TLSv1 583 Client Hello
    9   0.018635 198.51.100.162 → 198.51.100.163 TLSv1.2 1275 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   10   0.022618 198.51.100.163 → 198.51.100.162 TLSv1.2 192 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   11   0.023005 198.51.100.162 → 198.51.100.163 TLSv1.2 292 New Session Ticket, Change Cipher Spec, Encrypted Handshake Message
   12   0.023477 198.51.100.163 → 198.51.100.162 TLSv1.2 553 Application Data
   13   0.025753 198.51.100.162 → 198.51.100.163 TLSv1.2 208 Application Data
   14   0.025811 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   15   0.025817 198.51.100.163 → 198.51.100.162 TLSv1.2 103 Application Data
   16   0.025839 198.51.100.162 → 198.51.100.163 TCP 66 3389 → 40060 [ACK] Seq=1597 Ack=1260 Win=65536 Len=0 TSval=964065570 TSecr=2782521122
   17   0.025868 198.51.100.162 → 198.51.100.163 TLSv1.2 106 Application Data
   18   0.025887 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   19   0.025913 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   20   0.025928 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   21   0.025949 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   22   0.025963 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   23   0.025982 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   24   0.025994 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   25   0.026012 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   26   0.026024 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   27   0.026041 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   28   0.026053 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   29   0.026070 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   30   0.026082 198.51.100.163 → 198.51.100.162 TLSv1.2 107 Application Data
   31   0.026098 198.51.100.162 → 198.51.100.163 TLSv1.2 110 Application Data
   32   0.026159 198.51.100.163 → 198.51.100.162 TLSv1.2 446 Application Data
   33   0.037105 198.51.100.162 → 198.51.100.163 TLSv1.2 432 Application Data
   34   0.037324 198.51.100.163 → 198.51.100.162 TLSv1.2 269 Application Data
   35   0.037344 198.51.100.162 → 198.51.100.163 TLSv1.2 129 Application Data
   36   0.037362 198.51.100.162 → 198.51.100.163 TLSv1.2 520 Application Data
   37   0.037377 198.51.100.163 → 198.51.100.162 TCP 66 40060 → 3389 [ACK] Seq=2130 Ack=2828 Win=72704 Len=0 TSval=2782521134 TSecr=964065582
   38   0.045247 198.51.100.163 → 198.51.100.162 TLSv1.2 552 Application Data
   39   0.045307 198.51.100.163 → 198.51.100.162 TLSv1.2 132 Application Data
   40   0.045323 198.51.100.163 → 198.51.100.162 TLSv1.2 136 Application Data
… 30 more
```

</details>

## Mechanism: noisy benign background traffic (twelve scenarios)

**Who is who:** the client of the four workstation scenarios is the lab's `generator` service, a HOME_NET workstation (198.51.100.163, pinned); the clients of the three internet scenarios are `internet-1`, `internet-2` and `internet-3` (198.51.100.177-179, pinned in 198.51.100.176/28), and in those modes the generator only waits for them and sends nothing. The clients of tls-retry-reset-nat are `home-1` .. `home-5` (198.51.100.226-230 on the internal home network 198.51.100.224/28) behind the `router` service, a home NAT router whose lab-side address is 198.51.100.180; the generator again only coordinates. The server is the `victim` service (198.51.100.162, pinned): nginx on port 80, port 443 left closed, and the `responders` sidecar in the victim's network namespace answering DNS (udp 53), SMB (tcp 445) and RDP (tcp 3389) on the same address. In the four real-tool scenarios (dns-cdn, rdp-tls, tls-nosni, http-exe-download) the client is again the `generator`, now running dig, rdesktop or curl, and the server is the victim's address served by the `servers` sidecar in its network namespace (BIND on udp 53, xrdp on tcp 3389, an nginx appliance UI on tcp 8443) or by the victim's own nginx (http-exe-download); the responders, internet sources, router and home devices do not start in those modes. These are pinned TEST-NET stand-ins: a consumer sets `HOME_NET` to 198.51.100.160/28 so the internet sources count as external.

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
  W->>V: dig, rdesktop and curl to BIND, xrdp, the appliance UI and the download page
  V-->>W: rotating A records, TLS 1.2 without SAN, executable stubs
```

Every scenario is ordinary traffic that a network carries all day, and each one has made a rule false-alarm: the benign traces of montimage-projects/security-rule-generator#91 were tidy, so rules that were silent in the lab fired on real traffic. A rule must stay silent on these traces unless its attack class excludes the scenario (`references/mission.md` → *Benign scenario library*).

What a detector sees, per scenario: a one-byte segment on an idle web connection that is neither HTTP nor TLS (win-keepalive); a burst of RST/ACK with sequence number 0 from a closed port (tls-retry-reset, internet-scan); many requests over a few persistent connections (browser-cdn-burst); AAAA and A lookups (dns); an RDP connection request from an external host answered by the victim (rdp); an anonymous IPC$ tree connect from an external host (smb); single SYN probes to 23, 445 and 3389 from several external hosts (internet-scan); bursts of 30 RST/ACK with sequence number 0 to one NAT address, 3 s apart (tls-retry-reset-nat); DNS answers of 8 short-TTL A records whose address set changes between lookups (dns-cdn); a TLS ClientHello without server_name answered by a certificate without subjectAltName, on RDP (rdp-tls) and on an appliance web UI (tls-nosni); HTTP 200 responses whose body opens with MZ (http-exe-download).

How this lab produces it: real TCP stacks and servers; in the four real-tool scenarios, real clients (dig, rdesktop, curl) and real servers (BIND, xrdp, nginx), so no byte of those traces is hand-built. The only hand-built bytes are the keep-alive probe (the Linux kernel sends an empty keep-alive, so the workstation injects the one-byte variant through a raw socket, copying the connection's own sequence, acknowledgment, window and options) and the SMB and RDP responders' replies, which follow [MS-CIFS] and [MS-RDPBCGR] only as far as connection set-up.

### In this trace

```mermaid
sequenceDiagram
  participant W as Workstation (generator, rdesktop)
  participant V as RDP host (xrdp in servers)
  W->>V: X.224 Connection Request, mstshash cookie, Negotiation Request
  V-->>W: X.224 Connection Confirm, TLS selected
  W->>V: TLS 1.2 ClientHello, no server_name
  V-->>W: ServerHello, Certificate without subjectAltName
  W->>V: key exchange, Finished
  loop 8 s at the login screen
    V-->>W: encrypted RDP
    W->>V: encrypted RDP
  end
```

An administrator opens a Remote Desktop session by address to a host with its own self-signed certificate, as Windows' RDP host generates: the ClientHello has no SNI and the Certificate, readable under TLS 1.2, has no subjectAltName. The cookie names the built-in `Administrator` account and no password is sent. Real capture.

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
- [Elastic Load Balancing: how it works](https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/how-elastic-load-balancing-works.html) — the load balancer's DNS entry has a 60 s TTL and is updated as it scales.
- [Amazon Route 53: Multivalue answer routing](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-multivalue.html) — up to eight records per answer, different answers to different resolvers.
- [RFC 1035 section 3.2.1](https://www.rfc-editor.org/rfc/rfc1035#section-3.2.1) — the TTL bounds how long an answer may be cached.
- [RFC 6066 section 3: Server Name Indication](https://www.rfc-editor.org/rfc/rfc6066#section-3) — literal IP addresses are not permitted in server_name.
- [xrdp.ini(5), Debian bookworm](https://manpages.debian.org/bookworm/xrdp/xrdp.ini.5.en.html) — `security_layer=tls`, `ssl_protocols` and the certificate settings.
- [Apache httpd mime.types](https://svn.apache.org/repos/asf/httpd/httpd/trunk/docs/conf/mime.types) — application/x-msdownload for exe, dll, msi.

## What was checked

Expectations in `expect.json` (written from the mission before the trace was generated):

```json
[
  {"filter": "cotp.type==0x0e && ip.src==198.51.100.163 && tcp.dstport==3389", "min": 1, "claim": "rdesktop sends an X.224 Connection Request ([MS-RDPBCGR] 2.2.1.1)"},
  {"filter": "rdp.negReq.requestedProtocols", "min": 1, "claim": "the request carries an RDP Negotiation Request that offers TLS"},
  {"filter": "cotp.type==0x0d && ip.src==198.51.100.162 && tcp.srcport==3389", "min": 1, "claim": "xrdp answers with an X.224 Connection Confirm"},
  {"filter": "tls.handshake.type==1 && tcp.dstport==3389 && !tls.handshake.extensions_server_name", "min": 1, "claim": "the ClientHello carries no server_name: the client connects by address (RFC 6066 section 3) [cleartext field: ClientHello extensions]"},
  {"filter": "tls.handshake.extensions_server_name", "max": 0, "claim": "no server_name anywhere in the trace"},
  {"filter": "tls.handshake.type==2 && tls.handshake.version==0x0303 && tcp.srcport==3389", "min": 1, "claim": "xrdp pins TLS 1.2 (ssl_protocols=TLSv1.2) [cleartext field: ServerHello version]"},
  {"filter": "tls.handshake.type==2 && tls.handshake.extensions.supported_version==0x0304", "max": 0, "claim": "no TLS 1.3 negotiated, so the certificate stays readable"},
  {"filter": "tls.handshake.type==11 && tcp.srcport==3389 && !(x509af.extension.id==2.5.29.17)", "min": 1, "claim": "the server certificate has no subjectAltName extension (OID 2.5.29.17), like a host-generated RDP certificate [cleartext field: Certificate]"},
  {"filter": "x509af.extension.id==2.5.29.17", "max": 0, "claim": "no certificate in the trace carries subjectAltName"},
  {"filter": "tls.record.content_type==23 && tcp.port==3389", "min": 2, "endpoints": 2, "claim": "the session continues encrypted in both directions [record header: content type 23]"},
  {"filter": "rdp.rt_cookie contains \"mstshash=Administrator\"", "min": 1, "claim": "the cookie names Windows' built-in account, no credential (safety rule 5)"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 70 frames (1..10000)
- PASS 'cotp.type==0x0e && ip.src==198.51.100.163 && tcp.dstport==3389' matches 1 frame(s), expected 1..∞ [claim: rdesktop sends an X.224 Connection Request ([MS-RDPBCGR] 2.2.1.1)]
- PASS 'rdp.negReq.requestedProtocols' matches 1 frame(s), expected 1..∞ [claim: the request carries an RDP Negotiation Request that offers TLS]
- PASS 'cotp.type==0x0d && ip.src==198.51.100.162 && tcp.srcport==3389' matches 1 frame(s), expected 1..∞ [claim: xrdp answers with an X.224 Connection Confirm]
- PASS 'tls.handshake.type==1 && tcp.dstport==3389 && !tls.handshake.extensions_server_name' matches 1 frame(s), expected 1..∞ [claim: the ClientHello carries no server_name: the client connects by address (RFC 6066 section 3) [cleartext field: ClientHello extensions]]
- PASS 'tls.handshake.extensions_server_name' matches 0 frame(s), expected 0..0 [claim: no server_name anywhere in the trace]
- PASS 'tls.handshake.type==2 && tls.handshake.version==0x0303 && tcp.srcport==3389' matches 1 frame(s), expected 1..∞ [claim: xrdp pins TLS 1.2 (ssl_protocols=TLSv1.2) [cleartext field: ServerHello version]]
- PASS 'tls.handshake.type==2 && tls.handshake.extensions.supported_version==0x0304' matches 0 frame(s), expected 0..0 [claim: no TLS 1.3 negotiated, so the certificate stays readable]
- PASS 'tls.handshake.type==11 && tcp.srcport==3389 && !(x509af.extension.id==2.5.29.17)' matches 1 frame(s), expected 1..∞ [claim: the server certificate has no subjectAltName extension (OID 2.5.29.17), like a host-generated RDP certificate [cleartext field: Certificate]]
- PASS 'x509af.extension.id==2.5.29.17' matches 0 frame(s), expected 0..0 [claim: no certificate in the trace carries subjectAltName]
- PASS 'tls.record.content_type==23 && tcp.port==3389' matches 43 frame(s), expected 2..∞; 2 distinct source(s), expected >= 2 [claim: the session continues encrypted in both directions [record header: content type 23]]
- PASS 'rdp.rt_cookie contains "mstshash=Administrator"' matches 1 frame(s), expected 1..∞ [claim: the cookie names Windows' built-in account, no credential (safety rule 5)]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode rdp-tls"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/rdp-tls.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 14 checks, PASS"]
  s6["out/rdp-tls.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe, built on python:3.12-slim-bookworm pinned by digest with dig, rdesktop, Xvfb and curl pinned to their Debian 12 versions), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat; a `servers` sidecar in the victim's namespace (debian:12-slim pinned by digest: BIND 9.18.49, xrdp 0.9.21.1, nginx-light 1.22.1, certificates without subjectAltName generated at build) for dns-cdn, rdp-tls and tls-nosni; the victim's nginx serves the http-exe-download page and stubs.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> rdp-tls`
- **Environment:** `MODE=rdp-tls`, `PCAP=rdp-tls`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:us26-improve-labs` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/rdp-tls.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/benign_noise.py client rdp-tls 198.51.100.162` |
| servers | built from `servers-image/Dockerfile` | `sh /lab/servers.sh rdp-tls` (network of `service:victim`) |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-us26-improve-labs-benign-generator:latest` | `sha256:14ff13c3f903` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | — | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
| `cyberlab-us26-improve-labs-benign-servers:latest` | `sha256:d73cb205a936` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| base `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` | `` | — |  |
| base `debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:c59f6dfd2656` | `debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | linux/arm64/v8 |
| base `alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | `sha256:ab3fe4defd29` | `alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc` | linux/arm64/v8 |

- **Tools image:** `cyberlab/tools:us26-improve-labs` `sha256:38d34b50f18b` (TShark (Wireshark) 4.2.5 (Git commit 798e06a0f7be); tcpdump version 4.99.4; Python 3.12.13)
- **Host:** Docker 29.2.1 on linux/aarch64

Lab input files (recorded at generation; paths relative to the lab directory):

| File | SHA-256 | Now |
|---|---|---|
| [`benign_noise.py`](../benign_noise.py) | `a9fb24a706d2522a…` | same |
| [`docker-compose.yml`](../docker-compose.yml) | `71bf852907e89fe8…` | same |
| [`nginx.conf`](../nginx.conf) | `7cc78c189d0e9eb6…` | same |
| [`router.sh`](../router.sh) | `552734a4b15da3dd…` | same |
| [`generator-image/Dockerfile`](../generator-image/Dockerfile) | `e423c168636d2458…` | same |
| [`router-image/Dockerfile`](../router-image/Dockerfile) | `5bdedd0bff910e9b…` | same |
| [`servers-image/Dockerfile`](../servers-image/Dockerfile) | `6fc9e37025be16e7…` | same |
| [`servers-image/appliance.conf`](../servers-image/appliance.conf) | `8a58ecabf0139186…` | same |
| [`servers-image/cdn.invalid.db`](../servers-image/cdn.invalid.db) | `9950ea235873face…` | same |
| [`servers-image/named.conf`](../servers-image/named.conf) | `3fc43c625ed0b83f…` | same |
| [`servers-image/servers.sh`](../servers-image/servers.sh) | `16beb97d962547e7…` | same |

Generator output (last 1 lines of [`rdp-tls.generator.log`](rdp-tls.generator.log)):

```text
generator: rdesktop session to 198.51.100.162:3389 closed after 8 s
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`us26-improve-labs-benign`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> rdp-tls` with the copy as `<lab-dir>`. It regenerates `out/rdp-tls.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
