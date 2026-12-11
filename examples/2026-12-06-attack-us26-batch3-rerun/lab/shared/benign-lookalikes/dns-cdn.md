# dns-cdn.pcap

<!-- Written by cyberlab 1.9.0 on 2026-12-06T12:34:50Z; regenerate with: cyberlab doc <lab> dns-cdn.pcap -->

Benign: the workstation resolves 3 names of a CDN-style zone with dig, AAAA then A, and again after the 60 s TTL has expired; every A answer from the lab's BIND carries 8 A records with TTL 60, and the zone's updater has rotated each name to the next 8 of its 16 addresses in between, so each name shows 12 distinct addresses over 2 lookups; 6 multi-record answers reach the workstation. Third-pass variant (issue #77).

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `us26-improve-labs-benign` |
| Origin | **lab capture** |
| Created | 2026-12-06T12:24:08Z |
| Frames | 24 (ether, pcap) |
| Duration | 61.233068 seconds (first packet 2026-12-06 12:22:52.130337 UTC) |
| Size | 4198 bytes |
| SHA-256 | `2c8715dff03d6b5464735fbc3ef2ccf2661a9c862986329af384c67f7f7c03f4` |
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
  n0 -- "12 frames" --> n1
  n1 -- "12 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `42:03:85:0f:17:0d` | `generator` (built from `generator-image/`) | 12 | 12 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `ee:39:b8:87:f2:3e` | `victim` (`nginx:1.27-alpine`) | 12 | 12 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). For the third-pass real-tool variants (issue #77), real servers and clients pinned by version (BIND 9.18, xrdp 0.9.21, nginx 1.22, dig, rdesktop 1.9.0, curl 7.88) with defaults from the Route 53 multivalue answer and Elastic Load Balancing DNS documentation, RFC 6066 section 3 and nginx's mime types; TLS is pinned to 1.2 and every TLS claim uses cleartext ClientHello, ServerHello and Certificate fields or record headers (safety rule 5). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389; RDP with TLS 1.2 security over TCP 3389 (rdp-tls); TLS 1.2 over TCP 8443 (tls-nosni).
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, HTTPS retries from several devices behind one home NAT router, and (real-tool scenarios, issue #77) CDN-style DNS answers with several short-TTL A records, RDP over TLS without SNI, SNI-less TLS to an appliance with a self-signed certificate, and plain-HTTP executable downloads, all against one victim on an internal TEST-NET Docker network.
- **Requested:** 2026-12-06: dns-cdn, rdp-tls, tls-nosni and http-exe-download, third-pass real-tool variants designed after the US26 batch-3 false-positive measurements (issue #77); services are gated by compose profiles so a real-tool mode starts 4 containers; the first-pass services, traffic and defaults are unchanged (the generator image now adds dig, rdesktop, Xvfb and curl on the same Python 3.12)

### Exchange

24 of 24 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s DNS Standard query 0x15e2 AAAA www.shop.cdn.invalid OPT
  p1-->>p0: [2] 0.001 s DNS Standard query response 0x15e2 AAAA www.shop.cdn.inva…
  p0->>p1: [3] 0.025 s DNS Standard query 0x1218 A www.shop.cdn.invalid OPT
  p1-->>p0: [4] 0.026 s DNS Standard query response 0x1218 A www.shop.cdn.invalid…
  p0->>p1: [5] 0.048 s DNS Standard query 0x5401 AAAA img.shop.cdn.invalid OPT
  p1-->>p0: [6] 0.049 s DNS Standard query response 0x5401 AAAA img.shop.cdn.inva…
  p0->>p1: [7] 0.072 s DNS Standard query 0xc903 A img.shop.cdn.invalid OPT
  p1-->>p0: [8] 0.073 s DNS Standard query response 0xc903 A img.shop.cdn.invalid…
  p0->>p1: [9] 0.094 s DNS Standard query 0xbd46 AAAA api.app.cdn.invalid OPT
  p1-->>p0: [10] 0.095 s DNS Standard query response 0xbd46 AAAA api.app.cdn.inva…
  p0->>p1: [11] 0.117 s DNS Standard query 0xa26c A api.app.cdn.invalid OPT
  p1-->>p0: [12] 0.117 s DNS Standard query response 0xa26c A api.app.cdn.invalid…
  p0->>p1: [13] 61.133 s DNS Standard query 0x0202 AAAA www.shop.cdn.invalid OPT
  p1-->>p0: [14] 61.134 s DNS Standard query response 0x0202 AAAA www.shop.cdn.in…
  p0->>p1: [15] 61.154 s DNS Standard query 0xd11a A www.shop.cdn.invalid OPT
  p1-->>p0: [16] 61.155 s DNS Standard query response 0xd11a A www.shop.cdn.inval…
  p0->>p1: [17] 61.176 s DNS Standard query 0x9a16 AAAA img.shop.cdn.invalid OPT
  p1-->>p0: [18] 61.177 s DNS Standard query response 0x9a16 AAAA img.shop.cdn.in…
  p0->>p1: [19] 61.186 s DNS Standard query 0x7922 A img.shop.cdn.invalid OPT
  p1-->>p0: [20] 61.186 s DNS Standard query response 0x7922 A img.shop.cdn.inval…
  p0->>p1: [21] 61.211 s DNS Standard query 0xcd57 AAAA api.app.cdn.invalid OPT
  p1-->>p0: [22] 61.211 s DNS Standard query response 0xcd57 AAAA api.app.cdn.inv…
  p0->>p1: [23] 61.233 s DNS Standard query 0x6218 A api.app.cdn.invalid OPT
  p1-->>p0: [24] 61.233 s DNS Standard query response 0x6218 A api.app.cdn.invali…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 5 s, all directions"
  x-axis "seconds since the first frame" ["0", "5", "10", "15", "20", "25", "30", "35", "40", "45", "50", "55", "60"]
  y-axis "frames"
  bar [12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 12]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 24
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:24 bytes:3790
  ip                                     frames:24 bytes:3790
    udp                                  frames:24 bytes:3790
      dns                                frames:24 bytes:3790
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            12 2558 bytes      12 1232 bytes      24 3790 bytes     0.000000000        61.2331
```

Packets (`tshark -n -r dns-cdn.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x15e2 AAAA www.shop.cdn.invalid OPT
    2   0.000517 198.51.100.162 → 198.51.100.163 DNS 180 Standard query response 0x15e2 AAAA www.shop.cdn.invalid SOA ns.cdn.invalid OPT
    3   0.025011 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x1218 A www.shop.cdn.invalid OPT
    4   0.025727 198.51.100.162 → 198.51.100.163 DNS 247 Standard query response 0x1218 A www.shop.cdn.invalid A 203.0.113.36 A 203.0.113.37 A 203.0.113.34 A 203.0.113.38 A 203.0.113.32 A 203.0.113.33 …
    5   0.048387 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x5401 AAAA img.shop.cdn.invalid OPT
    6   0.048853 198.51.100.162 → 198.51.100.163 DNS 180 Standard query response 0x5401 AAAA img.shop.cdn.invalid SOA ns.cdn.invalid OPT
    7   0.072157 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0xc903 A img.shop.cdn.invalid OPT
    8   0.072675 198.51.100.162 → 198.51.100.163 DNS 247 Standard query response 0xc903 A img.shop.cdn.invalid A 203.0.113.66 A 203.0.113.71 A 203.0.113.64 A 203.0.113.69 A 203.0.113.70 A 203.0.113.67 …
    9   0.094425 198.51.100.163 → 198.51.100.162 DNS 102 Standard query 0xbd46 AAAA api.app.cdn.invalid OPT
   10   0.094941 198.51.100.162 → 198.51.100.163 DNS 179 Standard query response 0xbd46 AAAA api.app.cdn.invalid SOA ns.cdn.invalid OPT
   11   0.116799 198.51.100.163 → 198.51.100.162 DNS 102 Standard query 0xa26c A api.app.cdn.invalid OPT
   12   0.117207 198.51.100.162 → 198.51.100.163 DNS 246 Standard query response 0xa26c A api.app.cdn.invalid A 203.0.113.97 A 203.0.113.98 A 203.0.113.99 A 203.0.113.102 A 203.0.113.101 A 203.0.113.9 …
   13  61.132841 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x0202 AAAA www.shop.cdn.invalid OPT
   14  61.133644 198.51.100.162 → 198.51.100.163 DNS 180 Standard query response 0x0202 AAAA www.shop.cdn.invalid SOA ns.cdn.invalid OPT
   15  61.154347 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0xd11a A www.shop.cdn.invalid OPT
   16  61.154765 198.51.100.162 → 198.51.100.163 DNS 247 Standard query response 0xd11a A www.shop.cdn.invalid A 203.0.113.43 A 203.0.113.42 A 203.0.113.41 A 203.0.113.36 A 203.0.113.39 A 203.0.113.38 …
   17  61.176177 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x9a16 AAAA img.shop.cdn.invalid OPT
   18  61.176744 198.51.100.162 → 198.51.100.163 DNS 180 Standard query response 0x9a16 AAAA img.shop.cdn.invalid SOA ns.cdn.invalid OPT
   19  61.185892 198.51.100.163 → 198.51.100.162 DNS 103 Standard query 0x7922 A img.shop.cdn.invalid OPT
   20  61.186093 198.51.100.162 → 198.51.100.163 DNS 247 Standard query response 0x7922 A img.shop.cdn.invalid A 203.0.113.75 A 203.0.113.73 A 203.0.113.69 A 203.0.113.71 A 203.0.113.68 A 203.0.113.70 …
   21  61.210785 198.51.100.163 → 198.51.100.162 DNS 102 Standard query 0xcd57 AAAA api.app.cdn.invalid OPT
   22  61.211093 198.51.100.162 → 198.51.100.163 DNS 179 Standard query response 0xcd57 AAAA api.app.cdn.invalid SOA ns.cdn.invalid OPT
   23  61.232766 198.51.100.163 → 198.51.100.162 DNS 102 Standard query 0x6218 A api.app.cdn.invalid OPT
   24  61.233068 198.51.100.162 → 198.51.100.163 DNS 246 Standard query response 0x6218 A api.app.cdn.invalid A 203.0.113.107 A 203.0.113.103 A 203.0.113.105 A 203.0.113.106 A 203.0.113.100 A 203.0.11 …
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
  participant W as Workstation (generator, dig)
  participant V as Lab DNS (BIND in servers)
  loop 3 names of cdn.invalid
    W->>V: AAAA query
    V-->>W: NOERROR, no address
    W->>V: A query
    V-->>W: 8 A records, TTL 60
  end
  Note over V: the updater swaps 4 of each name's 8 addresses (nsupdate)
  Note over W,V: 61 s later, after the TTL has expired
  loop 3 names again
    W->>V: AAAA and A queries
    V-->>W: 8 A records, 4 of them new, TTL 60
  end
```

A load balancer's or CDN's DNS hands out a changing subset of a larger address pool with a short TTL, so one name shows many addresses within minutes. Each answer holds 8 A records with TTL 60 and no authority or additional records (`minimal-responses yes`); over the two lookups each name shows 12 distinct addresses, all TEST-NET-3 stand-ins (203.0.113.0/24). Real capture.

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
  {"filter": "dns.flags.response==0 && dns.qry.type==1 && ip.src==198.51.100.163 && udp.dstport==53", "min": 6, "claim": "each of the 3 CDN names is resolved twice (A), once and again after its TTL has expired"},
  {"filter": "dns.flags.response==0 && dns.qry.type==28 && ip.src==198.51.100.163", "min": 6, "claim": "an AAAA query before every A query (RFC 8305 section 3)"},
  {"filter": "dns.flags.response==0", "distinct": "dns.qry.name", "min": 3, "claim": "3 distinct CDN names"},
  {"filter": "dns.flags.response==1 && dns.flags.rcode==0 && dns.count.answers==8 && ip.src==198.51.100.162", "min": 6, "claim": "every A answer carries CDN_RECORDS=8 A records, the most a Route 53 multivalue answer returns"},
  {"filter": "dns.flags.response==1 && dns.a && dns.resp.ttl==60", "min": 6, "claim": "the A records carry the load balancer's TTL, CDN_TTL=60 s"},
  {"filter": "dns.a && (dns.resp.ttl > 60 || dns.resp.ttl < 60)", "max": 0, "claim": "no A answer carries another TTL (minimal responses: no authority or additional records)"},
  {"filter": "dns.flags.response==1 && dns.qry.name==\"www.shop.cdn.invalid\" && dns.a", "distinct": "dns.a", "min": 12, "claim": "the address set rotates: the second lookup of a name returns 4 addresses the first did not, 12 distinct over 2 lookups"},
  {"filter": "dns.flags.response==1 && dns.qry.name==\"api.app.cdn.invalid\" && dns.a", "distinct": "dns.a", "min": 12, "claim": "every name rotates the same way (12 distinct addresses over 2 lookups)"},
  {"filter": "dns.flags.response==1 && dns.count.answers>=5 && ip.dst==198.51.100.163", "window": 120, "min": 3, "claim": "3 or more multi-record answers reach the workstation within 120 s (one lookup round of 3 names)"},
  {"filter": "dns", "min": 24, "endpoints": 2, "claim": "queries and answers in both directions"},
  {"filter": "dns.qry.name && !(dns.qry.name matches \"\\\\.invalid$\")", "max": 0, "claim": "every queried name is under .invalid (safety rule 3)"},
  {"filter": "dns.a && !(dns.a==203.0.113.0/24) && !(dns.a==198.51.100.162)", "max": 0, "claim": "every answered address is a TEST-NET-3 stand-in for a CDN edge (RFC 5737)"},
  {"filter": "tcp", "max": 0, "claim": "the trace holds DNS only"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 24 frames (1..10000)
- PASS 'dns.flags.response==0 && dns.qry.type==1 && ip.src==198.51.100.163 && udp.dstport==53' matches 6 frame(s), expected 6..∞ [claim: each of the 3 CDN names is resolved twice (A), once and again after its TTL has expired]
- PASS 'dns.flags.response==0 && dns.qry.type==28 && ip.src==198.51.100.163' matches 6 frame(s), expected 6..∞ [claim: an AAAA query before every A query (RFC 8305 section 3)]
- PASS 'dns.flags.response==0' matches 12 frame(s) with 3 distinct dns.qry.name value(s), expected 3..∞ [claim: 3 distinct CDN names]
- PASS 'dns.flags.response==1 && dns.flags.rcode==0 && dns.count.answers==8 && ip.src==198.51.100.162' matches 6 frame(s), expected 6..∞ [claim: every A answer carries CDN_RECORDS=8 A records, the most a Route 53 multivalue answer returns]
- PASS 'dns.flags.response==1 && dns.a && dns.resp.ttl==60' matches 6 frame(s), expected 6..∞ [claim: the A records carry the load balancer's TTL, CDN_TTL=60 s]
- PASS 'dns.a && (dns.resp.ttl > 60 || dns.resp.ttl < 60)' matches 0 frame(s), expected 0..0 [claim: no A answer carries another TTL (minimal responses: no authority or additional records)]
- PASS 'dns.flags.response==1 && dns.qry.name=="www.shop.cdn.invalid" && dns.a' matches 2 frame(s) with 12 distinct dns.a value(s), expected 12..∞ [claim: the address set rotates: the second lookup of a name returns 4 addresses the first did not, 12 distinct over 2 lookups]
- PASS 'dns.flags.response==1 && dns.qry.name=="api.app.cdn.invalid" && dns.a' matches 2 frame(s) with 12 distinct dns.a value(s), expected 12..∞ [claim: every name rotates the same way (12 distinct addresses over 2 lookups)]
- PASS 'dns.flags.response==1 && dns.count.answers>=5 && ip.dst==198.51.100.163' matches 6 frame(s), at most 6 in any 120 s window, expected 3..∞ in 120 s [claim: 3 or more multi-record answers reach the workstation within 120 s (one lookup round of 3 names)]
- PASS 'dns' matches 24 frame(s), expected 24..∞; 2 distinct source(s), expected >= 2 [claim: queries and answers in both directions]
- PASS 'dns.qry.name && !(dns.qry.name matches "\\.invalid$")' matches 0 frame(s), expected 0..0 [claim: every queried name is under .invalid (safety rule 3)]
- PASS 'dns.a && !(dns.a==203.0.113.0/24) && !(dns.a==198.51.100.162)' matches 0 frame(s), expected 0..0 [claim: every answered address is a TEST-NET-3 stand-in for a CDN edge (RFC 5737)]
- PASS 'tcp' matches 0 frame(s), expected 0..0 [claim: the trace holds DNS only]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dns-cdn"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dns-cdn.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 16 checks, PASS"]
  s6["out/dns-cdn.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe, built on python:3.12-slim-bookworm pinned by digest with dig, rdesktop, Xvfb and curl pinned to their Debian 12 versions), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat; a `servers` sidecar in the victim's namespace (debian:12-slim pinned by digest: BIND 9.18.49, xrdp 0.9.21.1, nginx-light 1.22.1, certificates without subjectAltName generated at build) for dns-cdn, rdp-tls and tls-nosni; the victim's nginx serves the http-exe-download page and stubs.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> dns-cdn`
- **Environment:** `MODE=dns-cdn`, `PCAP=dns-cdn`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:us26-improve-labs` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dns-cdn.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/benign_noise.py client dns-cdn 198.51.100.162` |
| servers | built from `servers-image/Dockerfile` | `sh /lab/servers.sh dns-cdn` (network of `service:victim`) |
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

Generator output (last 3 lines of [`dns-cdn.generator.log`](dns-cdn.generator.log)):

```text
generator: www.shop.cdn.invalid: 12 distinct addresses over 2 lookups
generator: img.shop.cdn.invalid: 12 distinct addresses over 2 lookups
generator: api.app.cdn.invalid: 12 distinct addresses over 2 lookups
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`us26-improve-labs-benign`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dns-cdn` with the copy as `<lab-dir>`. It regenerates `out/dns-cdn.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
