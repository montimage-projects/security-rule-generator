# http-exe-download.pcap

<!-- Written by cyberlab 1.9.0 on 2026-12-06T12:34:50Z; regenerate with: cyberlab doc <lab> http-exe-download.pcap -->

Benign: a browser (Chrome on Windows headers) opens a vendor download page over plain HTTP, then downloads an installer and an update (.exe) it links to; each 200 response is application/octet-stream, sent as an attachment, and its body is an inert stub that opens with MZ and holds no PE header and no code. Third-pass variant (issue #77).

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `us26-improve-labs-benign` |
| Origin | **lab capture** |
| Created | 2026-12-06T12:25:22Z |
| Frames | 30 (ether, pcap) |
| Duration | 0.021412 seconds (first packet 2026-12-06 12:25:17.508719 UTC) |
| Size | 4649 bytes |
| SHA-256 | `6ca344f319519d1bb13ef6a348ee79cc6c43bb3ecf5f04b3b0e6dd96d0983137` |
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
  n0 -- "18 frames" --> n1
  n1 -- "12 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `3e:15:72:5d:29:91` | `generator` (built from `generator-image/`) | 18 | 12 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `16:c7:d5:f6:18:5a` | `victim` (`nginx:1.27-alpine`) | 12 | 18 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). For the third-pass real-tool variants (issue #77), real servers and clients pinned by version (BIND 9.18, xrdp 0.9.21, nginx 1.22, dig, rdesktop 1.9.0, curl 7.88) with defaults from the Route 53 multivalue answer and Elastic Load Balancing DNS documentation, RFC 6066 section 3 and nginx's mime types; TLS is pinned to 1.2 and every TLS claim uses cleartext ClientHello, ServerHello and Certificate fields or record headers (safety rule 5). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389; RDP with TLS 1.2 security over TCP 3389 (rdp-tls); TLS 1.2 over TCP 8443 (tls-nosni).
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, HTTPS retries from several devices behind one home NAT router, and (real-tool scenarios, issue #77) CDN-style DNS answers with several short-TTL A records, RDP over TLS without SNI, SNI-less TLS to an appliance with a self-signed certificate, and plain-HTTP executable downloads, all against one victim on an internal TEST-NET Docker network.
- **Requested:** 2026-12-06: dns-cdn, rdp-tls, tls-nosni and http-exe-download, third-pass real-tool variants designed after the US26 batch-3 false-positive measurements (issue #77); services are gated by compose profiles so a real-tool mode starts 4 containers; the first-pass services, traffic and defaults are unchanged (the generator image now adds dig, rdesktop, Xvfb and curl on the same Python 3.12)

### Exchange

9 of 30 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 52694 → 80 [SYN]
  p0->>p1: [4] 0.000 s HTTP GET /downloads/ HTTP/1.1
  p1-->>p0: [6] 0.001 s HTTP HTTP/1.1 200 OK  (text/html)
  p0->>p1: [11] 0.009 s TCP 52708 → 80 [SYN]
  p0->>p1: [14] 0.009 s HTTP GET /downloads/AppSetup-2.4.1.exe HTTP/1.1
  p1-->>p0: [16] 0.009 s HTTP HTTP/1.1 200 OK
  p0->>p1: [21] 0.021 s TCP 52714 → 80 [SYN]
  p0->>p1: [24] 0.021 s HTTP GET /updates/AppUpdate-2.4.2.exe HTTP/1.1
  p1-->>p0: [26] 0.021 s HTTP HTTP/1.1 200 OK
  Note over p0,p1: 21 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.001 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.001", "0.002", "0.003", "0.004", "0.005", "0.006", "0.007", "0.008", "0.009", "0.01", "0.011", "0.012", "0.013", "0.014", "0.015", "0.016", "0.017", "0.018", "0.019", "0.02", "0.021"]
  y-axis "frames"
  bar [9, 1, 0, 0, 0, 0, 0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 7]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 24
  "HTTP" : 6
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:30 bytes:4145
  ip                                     frames:30 bytes:4145
    tcp                                  frames:30 bytes:4145
      http                               frames:6 bytes:2513
        data-text-lines                  frames:1 bytes:323
        data                             frames:2 bytes:776
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            12 1717 bytes      18 2428 bytes      30 4145 bytes     0.000000000         0.0214
```

Packets (`tshark -n -r http-exe-download.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 TCP 74 52694 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782578332 TSecr=0 WS=1024
    2   0.000043 198.51.100.162 → 198.51.100.163 TCP 74 80 → 52694 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964122780 TSecr=2782578332 WS=1024
    3   0.000081 198.51.100.163 → 198.51.100.162 TCP 66 52694 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782578332 TSecr=964122780
    4   0.000159 198.51.100.163 → 198.51.100.162 HTTP 431 GET /downloads/ HTTP/1.1 
    5   0.000163 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52694 [ACK] Seq=1 Ack=366 Win=65536 Len=0 TSval=964122780 TSecr=2782578332
    6   0.000549 198.51.100.162 → 198.51.100.163 HTTP 323 HTTP/1.1 200 OK  (text/html)
    7   0.000627 198.51.100.163 → 198.51.100.162 TCP 66 52694 → 80 [ACK] Seq=366 Ack=258 Win=64512 Len=0 TSval=2782578332 TSecr=964122780
    8   0.000783 198.51.100.163 → 198.51.100.162 TCP 66 52694 → 80 [FIN, ACK] Seq=366 Ack=258 Win=64512 Len=0 TSval=2782578332 TSecr=964122780
    9   0.000938 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52694 [FIN, ACK] Seq=258 Ack=367 Win=65536 Len=0 TSval=964122781 TSecr=2782578332
   10   0.001015 198.51.100.163 → 198.51.100.162 TCP 66 52694 → 80 [ACK] Seq=367 Ack=259 Win=64512 Len=0 TSval=2782578333 TSecr=964122781
   11   0.008756 198.51.100.163 → 198.51.100.162 TCP 74 52708 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782578340 TSecr=0 WS=1024
   12   0.008774 198.51.100.162 → 198.51.100.163 TCP 74 80 → 52708 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964122788 TSecr=2782578340 WS=1024
   13   0.008785 198.51.100.163 → 198.51.100.162 TCP 66 52708 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782578340 TSecr=964122788
   14   0.008821 198.51.100.163 → 198.51.100.162 HTTP 492 GET /downloads/AppSetup-2.4.1.exe HTTP/1.1 
   15   0.008824 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52708 [ACK] Seq=1 Ack=427 Win=65536 Len=0 TSval=964122789 TSecr=2782578341
   16   0.008976 198.51.100.162 → 198.51.100.163 HTTP 387 HTTP/1.1 200 OK 
   17   0.009032 198.51.100.163 → 198.51.100.162 TCP 66 52708 → 80 [ACK] Seq=427 Ack=322 Win=64512 Len=0 TSval=2782578341 TSecr=964122789
   18   0.009280 198.51.100.163 → 198.51.100.162 TCP 66 52708 → 80 [FIN, ACK] Seq=427 Ack=322 Win=64512 Len=0 TSval=2782578341 TSecr=964122789
   19   0.009318 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52708 [FIN, ACK] Seq=322 Ack=428 Win=65536 Len=0 TSval=964122789 TSecr=2782578341
   20   0.009341 198.51.100.163 → 198.51.100.162 TCP 66 52708 → 80 [ACK] Seq=428 Ack=323 Win=64512 Len=0 TSval=2782578341 TSecr=964122789
   21   0.020931 198.51.100.163 → 198.51.100.162 TCP 74 52714 → 80 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782578353 TSecr=0 WS=1024
   22   0.020965 198.51.100.162 → 198.51.100.163 TCP 74 80 → 52714 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964122801 TSecr=2782578353 WS=1024
   23   0.020990 198.51.100.163 → 198.51.100.162 TCP 66 52714 → 80 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782578353 TSecr=964122801
   24   0.021044 198.51.100.163 → 198.51.100.162 HTTP 491 GET /updates/AppUpdate-2.4.2.exe HTTP/1.1 
   25   0.021048 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52714 [ACK] Seq=1 Ack=426 Win=65536 Len=0 TSval=964122801 TSecr=2782578353
   26   0.021228 198.51.100.162 → 198.51.100.163 HTTP 389 HTTP/1.1 200 OK 
   27   0.021266 198.51.100.163 → 198.51.100.162 TCP 66 52714 → 80 [ACK] Seq=426 Ack=324 Win=64512 Len=0 TSval=2782578353 TSecr=964122801
   28   0.021363 198.51.100.163 → 198.51.100.162 TCP 66 52714 → 80 [FIN, ACK] Seq=426 Ack=324 Win=64512 Len=0 TSval=2782578353 TSecr=964122801
   29   0.021393 198.51.100.162 → 198.51.100.163 TCP 66 80 → 52714 [FIN, ACK] Seq=324 Ack=427 Win=65536 Len=0 TSval=964122801 TSecr=2782578353
   30   0.021412 198.51.100.163 → 198.51.100.162 TCP 66 52714 → 80 [ACK] Seq=427 Ack=325 Win=64512 Len=0 TSval=2782578353 TSecr=964122801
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
  participant W as Browser (generator, curl with Chrome headers)
  participant V as Vendor site (nginx)
  W->>V: GET /downloads/
  V-->>W: 200 text/html, link to the installer
  W->>V: GET /downloads/AppSetup-2.4.1.exe, Referer the page
  V-->>W: 200 application/octet-stream, attachment, body MZ stub
  W->>V: GET /updates/AppUpdate-2.4.2.exe
  V-->>W: 200 application/octet-stream, attachment, body MZ stub
```

A user downloads an installer and its update from a vendor site that still serves plain HTTP. Each body is an inert stub: the two bytes `MZ` that open every DOS/PE file, then a text label, no PE header and no code (safety rule 2). The headers are Chrome's on Windows (the reduced User-Agent `Chrome/120.0.0.0`). Real capture.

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
  {"filter": "http.request.method==\"GET\" && ip.src==198.51.100.163 && http.request.uri==\"/downloads/\"", "min": 1, "claim": "the browser opens the vendor download page first"},
  {"filter": "http.request.method==\"GET\" && ip.src==198.51.100.163 && http.request.uri matches \"\\\\.exe$\"", "min": 2, "claim": "then downloads the installer and the update (.exe) over plain HTTP"},
  {"filter": "http.request && http.user_agent contains \"Chrome/120.0.0.0\" && http.accept_language", "min": 3, "claim": "every request carries normal browser headers (Chrome on Windows User-Agent, Accept-Language)"},
  {"filter": "http.request && http.referer contains \"/downloads/\"", "min": 2, "claim": "each download is referred by the download page"},
  {"filter": "http.response.code==200 && ip.src==198.51.100.162 && http.content_type==\"application/octet-stream\"", "min": 2, "claim": "the server answers each download with 200 and nginx's mime type for .exe, application/octet-stream"},
  {"filter": "http.response.code==200 && http.file_data[0:2]==4d:5a", "min": 2, "claim": "each download body starts with the DOS/PE magic MZ"},
  {"filter": "http.response.code==200 && frame contains \"LAB-INERT-STUB\"", "min": 2, "claim": "each body is the inert stub: MZ then a text label, no PE header, no code (safety rule 2)"},
  {"filter": "http.response && frame contains \"Content-Disposition: attachment\"", "min": 2, "claim": "each download is sent as an attachment with its file name"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 30 frames (1..10000)
- PASS 'http.request.method=="GET" && ip.src==198.51.100.163 && http.request.uri=="/downloads/"' matches 1 frame(s), expected 1..∞ [claim: the browser opens the vendor download page first]
- PASS 'http.request.method=="GET" && ip.src==198.51.100.163 && http.request.uri matches "\\.exe$"' matches 2 frame(s), expected 2..∞ [claim: then downloads the installer and the update (.exe) over plain HTTP]
- PASS 'http.request && http.user_agent contains "Chrome/120.0.0.0" && http.accept_language' matches 3 frame(s), expected 3..∞ [claim: every request carries normal browser headers (Chrome on Windows User-Agent, Accept-Language)]
- PASS 'http.request && http.referer contains "/downloads/"' matches 2 frame(s), expected 2..∞ [claim: each download is referred by the download page]
- PASS 'http.response.code==200 && ip.src==198.51.100.162 && http.content_type=="application/octet-stream"' matches 2 frame(s), expected 2..∞ [claim: the server answers each download with 200 and nginx's mime type for .exe, application/octet-stream]
- PASS 'http.response.code==200 && http.file_data[0:2]==4d:5a' matches 2 frame(s), expected 2..∞ [claim: each download body starts with the DOS/PE magic MZ]
- PASS 'http.response.code==200 && frame contains "LAB-INERT-STUB"' matches 2 frame(s), expected 2..∞ [claim: each body is the inert stub: MZ then a text label, no PE header, no code (safety rule 2)]
- PASS 'http.response && frame contains "Content-Disposition: attachment"' matches 2 frame(s), expected 2..∞ [claim: each download is sent as an attachment with its file name]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode http-exe-download"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/http-exe-download.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 11 checks, PASS"]
  s6["out/http-exe-download.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe, built on python:3.12-slim-bookworm pinned by digest with dig, rdesktop, Xvfb and curl pinned to their Debian 12 versions), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat; a `servers` sidecar in the victim's namespace (debian:12-slim pinned by digest: BIND 9.18.49, xrdp 0.9.21.1, nginx-light 1.22.1, certificates without subjectAltName generated at build) for dns-cdn, rdp-tls and tls-nosni; the victim's nginx serves the http-exe-download page and stubs.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> http-exe-download`
- **Environment:** `MODE=http-exe-download`, `PCAP=http-exe-download`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:us26-improve-labs` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/http-exe-download.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/benign_noise.py client http-exe-download 198.51.100.162` |
| victim | `nginx:1.27-alpine` | the image's default command |

Images at generation:

| Image | Image ID | Registry digest | Platform |
|---|---|---|---|
| `cyberlab-us26-improve-labs-benign-generator:latest` | `sha256:14ff13c3f903` | built locally (rebuild it from its Dockerfile) | linux/arm64 |
| `cyberlab/tools:local` | `sha256:38d34b50f18b` | — | linux/arm64 |
| `nginx:1.27-alpine` | `sha256:96868d9fa38f` | `nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | linux/arm64/v8 |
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

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`us26-improve-labs-benign`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> http-exe-download` with the copy as `<lab-dir>`. It regenerates `out/http-exe-download.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
