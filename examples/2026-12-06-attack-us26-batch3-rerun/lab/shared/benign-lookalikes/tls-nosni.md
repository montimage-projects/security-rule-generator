# tls-nosni.pcap

<!-- Written by cyberlab 1.9.0 on 2026-12-06T12:34:50Z; regenerate with: cyberlab doc <lab> tls-nosni.pcap -->

Benign: the workstation opens 3 pages of an appliance web UI on the victim's TLS 1.2 port 8443 by address with curl: 3 connections, each ClientHello without server_name, each server Certificate self-signed without subjectAltName (cleartext handshake fields), each request and response encrypted (record headers). Third-pass variant (issue #77).

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `us26-improve-labs-benign` |
| Origin | **lab capture** |
| Created | 2026-12-06T12:25:08Z |
| Frames | 45 (ether, pcap) |
| Duration | 0.037564 seconds (first packet 2026-12-06 12:24:53.458079 UTC) |
| Size | 10541 bytes |
| SHA-256 | `1be8ccb3501b14730caf9e95488fccb97df7188d20fd42ec03dc025572b7e373` |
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
  n0 -- "27 frames" --> n1
  n1 -- "18 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `a6:07:7e:3d:60:b6` | `generator` (built from `generator-image/`) | 27 | 18 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `12:0c:8d:f9:72:50` | `victim` (`nginx:1.27-alpine`) | 18 | 27 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). For the third-pass real-tool variants (issue #77), real servers and clients pinned by version (BIND 9.18, xrdp 0.9.21, nginx 1.22, dig, rdesktop 1.9.0, curl 7.88) with defaults from the Route 53 multivalue answer and Elastic Load Balancing DNS documentation, RFC 6066 section 3 and nginx's mime types; TLS is pinned to 1.2 and every TLS claim uses cleartext ClientHello, ServerHello and Certificate fields or record headers (safety rule 5). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389; RDP with TLS 1.2 security over TCP 3389 (rdp-tls); TLS 1.2 over TCP 8443 (tls-nosni).
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, HTTPS retries from several devices behind one home NAT router, and (real-tool scenarios, issue #77) CDN-style DNS answers with several short-TTL A records, RDP over TLS without SNI, SNI-less TLS to an appliance with a self-signed certificate, and plain-HTTP executable downloads, all against one victim on an internal TEST-NET Docker network.
- **Requested:** 2026-12-06: dns-cdn, rdp-tls, tls-nosni and http-exe-download, third-pass real-tool variants designed after the US26 batch-3 false-positive measurements (issue #77); services are gated by compose profiles so a real-tool mode starts 4 containers; the first-pass services, traffic and defaults are unchanged (the generator image now adds dig, rdesktop, Xvfb and curl on the same Python 3.12)

### Exchange

24 of 45 frames, in order (TCP SYN/ACK, FIN and ACK segments without payload left out), from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 35192 → 8443 [SYN]
  p0->>p1: [4] 0.002 s TLSv1 Client Hello
  p1-->>p0: [6] 0.004 s TLSv1.2 Server Hello, Certificate, Server Key Exchange, S…
  p0->>p1: [8] 0.005 s TLSv1.2 Client Key Exchange, Change Cipher Spec, Encrypte…
  p1-->>p0: [9] 0.005 s TLSv1.2 Change Cipher Spec, Encrypted Handshake Message
  p0->>p1: [10] 0.006 s TLSv1.2 Application Data
  p1-->>p0: [11] 0.006 s TLSv1.2 Application Data
  p0->>p1: [12] 0.006 s TLSv1.2 Encrypted Alert
  p0->>p1: [16] 0.019 s TCP 35204 → 8443 [SYN]
  p0->>p1: [19] 0.021 s TLSv1 Client Hello
  p1-->>p0: [21] 0.022 s TLSv1.2 Server Hello, Certificate, Server Key Exchange, …
  p0->>p1: [23] 0.023 s TLSv1.2 Client Key Exchange, Change Cipher Spec, Encrypt…
  p1-->>p0: [24] 0.024 s TLSv1.2 Change Cipher Spec, Encrypted Handshake Message
  p0->>p1: [25] 0.024 s TLSv1.2 Application Data
  p1-->>p0: [26] 0.024 s TLSv1.2 Application Data
  p0->>p1: [27] 0.024 s TLSv1.2 Encrypted Alert
  p0->>p1: [31] 0.034 s TCP 35216 → 8443 [SYN]
  p0->>p1: [34] 0.035 s TLSv1 Client Hello
  p1-->>p0: [36] 0.036 s TLSv1.2 Server Hello, Certificate, Server Key Exchange, …
  p0->>p1: [38] 0.037 s TLSv1.2 Client Key Exchange, Change Cipher Spec, Encrypt…
  p1-->>p0: [39] 0.037 s TLSv1.2 Change Cipher Spec, Encrypted Handshake Message
  p0->>p1: [40] 0.037 s TLSv1.2 Application Data
  p1-->>p0: [41] 0.037 s TLSv1.2 Application Data
  p0->>p1: [42] 0.037 s TLSv1.2 Encrypted Alert
  Note over p0,p1: 21 more frame(s) not drawn, 21 of them TCP SYN/ACK, FIN and ACK segments without payload
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.002 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.002", "0.004", "0.006", "0.008", "0.01", "0.012", "0.014", "0.016", "0.018", "0.02", "0.022", "0.024", "0.026", "0.028", "0.03", "0.032", "0.034", "0.036"]
  y-axis "frames"
  bar [5, 0, 9, 1, 0, 0, 0, 0, 0, 3, 2, 6, 4, 0, 0, 0, 3, 2, 10]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 24
  "TLSv1.2" : 18
  "TLSv1" : 3
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:45 bytes:9797
  ip                                     frames:45 bytes:9797
    tcp                                  frames:45 bytes:9797
      tls                                frames:21 bytes:8165
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            18 5717 bytes      27 4080 bytes      45 9797 bytes     0.000000000         0.0376
```

Packets (first 40 of 45) (`tshark -n -r tls-nosni.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 TCP 74 35192 → 8443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782554281 TSecr=0 WS=1024
    2   0.000038 198.51.100.162 → 198.51.100.163 TCP 74 8443 → 35192 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964098729 TSecr=2782554281 WS=1024
    3   0.000057 198.51.100.163 → 198.51.100.162 TCP 66 35192 → 8443 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782554281 TSecr=964098729
    4   0.001724 198.51.100.163 → 198.51.100.162 TLSv1 583 Client Hello
    5   0.001741 198.51.100.162 → 198.51.100.163 TCP 66 8443 → 35192 [ACK] Seq=1 Ack=518 Win=65536 Len=0 TSval=964098731 TSecr=2782554283
    6   0.004217 198.51.100.162 → 198.51.100.163 TLSv1.2 1291 Server Hello, Certificate, Server Key Exchange, Server Hello Done
    7   0.004279 198.51.100.163 → 198.51.100.162 TCP 66 35192 → 8443 [ACK] Seq=518 Ack=1226 Win=67584 Len=0 TSval=2782554285 TSecr=964098733
    8   0.004942 198.51.100.163 → 198.51.100.162 TLSv1.2 159 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
    9   0.005426 198.51.100.162 → 198.51.100.163 TLSv1.2 117 Change Cipher Spec, Encrypted Handshake Message
   10   0.005656 198.51.100.163 → 198.51.100.162 TLSv1.2 178 Application Data
   11   0.005777 198.51.100.162 → 198.51.100.163 TLSv1.2 305 Application Data
   12   0.005916 198.51.100.163 → 198.51.100.162 TLSv1.2 97 Encrypted Alert
   13   0.005950 198.51.100.163 → 198.51.100.162 TCP 66 35192 → 8443 [FIN, ACK] Seq=754 Ack=1516 Win=70656 Len=0 TSval=2782554287 TSecr=964098735
   14   0.005973 198.51.100.162 → 198.51.100.163 TCP 66 8443 → 35192 [FIN, ACK] Seq=1516 Ack=755 Win=65536 Len=0 TSval=964098735 TSecr=2782554287
   15   0.006004 198.51.100.163 → 198.51.100.162 TCP 66 35192 → 8443 [ACK] Seq=755 Ack=1517 Win=70656 Len=0 TSval=2782554287 TSecr=964098735
   16   0.018537 198.51.100.163 → 198.51.100.162 TCP 74 35204 → 8443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782554300 TSecr=0 WS=1024
   17   0.018578 198.51.100.162 → 198.51.100.163 TCP 74 8443 → 35204 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964098748 TSecr=2782554300 WS=1024
   18   0.018613 198.51.100.163 → 198.51.100.162 TCP 66 35204 → 8443 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782554300 TSecr=964098748
   19   0.020598 198.51.100.163 → 198.51.100.162 TLSv1 583 Client Hello
   20   0.020627 198.51.100.162 → 198.51.100.163 TCP 66 8443 → 35204 [ACK] Seq=1 Ack=518 Win=65536 Len=0 TSval=964098750 TSecr=2782554302
   21   0.022134 198.51.100.162 → 198.51.100.163 TLSv1.2 1291 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   22   0.022171 198.51.100.163 → 198.51.100.162 TCP 66 35204 → 8443 [ACK] Seq=518 Ack=1226 Win=67584 Len=0 TSval=2782554303 TSecr=964098751
   23   0.023196 198.51.100.163 → 198.51.100.162 TLSv1.2 159 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   24   0.023588 198.51.100.162 → 198.51.100.163 TLSv1.2 117 Change Cipher Spec, Encrypted Handshake Message
   25   0.023849 198.51.100.163 → 198.51.100.162 TLSv1.2 183 Application Data
   26   0.023941 198.51.100.162 → 198.51.100.163 TLSv1.2 305 Application Data
   27   0.024135 198.51.100.163 → 198.51.100.162 TLSv1.2 97 Encrypted Alert
   28   0.024183 198.51.100.163 → 198.51.100.162 TCP 66 35204 → 8443 [FIN, ACK] Seq=759 Ack=1516 Win=70656 Len=0 TSval=2782554305 TSecr=964098753
   29   0.024198 198.51.100.162 → 198.51.100.163 TCP 66 8443 → 35204 [FIN, ACK] Seq=1516 Ack=760 Win=65536 Len=0 TSval=964098753 TSecr=2782554305
   30   0.024238 198.51.100.163 → 198.51.100.162 TCP 66 35204 → 8443 [ACK] Seq=760 Ack=1517 Win=70656 Len=0 TSval=2782554305 TSecr=964098753
   31   0.033707 198.51.100.163 → 198.51.100.162 TCP 74 35216 → 8443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2782554315 TSecr=0 WS=1024
   32   0.033750 198.51.100.162 → 198.51.100.163 TCP 74 8443 → 35216 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=964098763 TSecr=2782554315 WS=1024
   33   0.033768 198.51.100.163 → 198.51.100.162 TCP 66 35216 → 8443 [ACK] Seq=1 Ack=1 Win=64512 Len=0 TSval=2782554315 TSecr=964098763
   34   0.034916 198.51.100.163 → 198.51.100.162 TLSv1 583 Client Hello
   35   0.034923 198.51.100.162 → 198.51.100.163 TCP 66 8443 → 35216 [ACK] Seq=1 Ack=518 Win=65536 Len=0 TSval=964098764 TSecr=2782554316
   36   0.036401 198.51.100.162 → 198.51.100.163 TLSv1.2 1291 Server Hello, Certificate, Server Key Exchange, Server Hello Done
   37   0.036446 198.51.100.163 → 198.51.100.162 TCP 66 35216 → 8443 [ACK] Seq=518 Ack=1226 Win=67584 Len=0 TSval=2782554317 TSecr=964098765
   38   0.036972 198.51.100.163 → 198.51.100.162 TLSv1.2 159 Client Key Exchange, Change Cipher Spec, Encrypted Handshake Message
   39   0.037180 198.51.100.162 → 198.51.100.163 TLSv1.2 117 Change Cipher Spec, Encrypted Handshake Message
   40   0.037312 198.51.100.163 → 198.51.100.162 TLSv1.2 188 Application Data
… 5 more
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
  participant W as Workstation (generator, curl)
  participant V as Appliance UI (nginx in servers, 8443)
  loop 3 pages, one connection each
    W->>V: TLS 1.2 ClientHello, no server_name
    V-->>W: ServerHello, self-signed Certificate without subjectAltName
    W->>V: encrypted GET
    V-->>W: encrypted 200
  end
```

A NAS, printer or switch web UI is opened by address and presents a self-signed certificate; the client accepts it (`curl -k`, as a person clicks through a browser warning). Real capture.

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
  {"filter": "tls.handshake.type==1 && ip.src==198.51.100.163 && tcp.dstport==8443 && !tls.handshake.extensions_server_name", "min": 3, "claim": "3 ClientHellos to the appliance UI on 8443, none with a server_name: curl reaches it by address (RFC 6066 section 3) [cleartext field: ClientHello extensions]"},
  {"filter": "tls.handshake.type==1 && tcp.dstport==8443", "distinct": "tcp.stream", "min": 3, "claim": "one TLS connection per page (/, /login, /api/status)"},
  {"filter": "tls.handshake.extensions_server_name", "max": 0, "claim": "no server_name anywhere in the trace"},
  {"filter": "tls.handshake.type==2 && tls.handshake.version==0x0303 && tcp.srcport==8443", "min": 3, "claim": "the appliance pins TLS 1.2 [cleartext field: ServerHello version]"},
  {"filter": "tls.handshake.type==11 && tcp.srcport==8443 && !(x509af.extension.id==2.5.29.17)", "min": 3, "claim": "the appliance certificate is self-signed with no subjectAltName (OID 2.5.29.17) [cleartext field: Certificate]"},
  {"filter": "x509af.extension.id==2.5.29.17", "max": 0, "claim": "no certificate in the trace carries subjectAltName"},
  {"filter": "tls.record.content_type==23 && tcp.port==8443", "min": 6, "endpoints": 2, "claim": "each request and response travels encrypted [record header: content type 23]"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 45 frames (1..10000)
- PASS 'tls.handshake.type==1 && ip.src==198.51.100.163 && tcp.dstport==8443 && !tls.handshake.extensions_server_name' matches 3 frame(s), expected 3..∞ [claim: 3 ClientHellos to the appliance UI on 8443, none with a server_name: curl reaches it by address (RFC 6066 section 3) [cleartext field: ClientHello extensions]]
- PASS 'tls.handshake.type==1 && tcp.dstport==8443' matches 3 frame(s) with 3 distinct tcp.stream value(s), expected 3..∞ [claim: one TLS connection per page (/, /login, /api/status)]
- PASS 'tls.handshake.extensions_server_name' matches 0 frame(s), expected 0..0 [claim: no server_name anywhere in the trace]
- PASS 'tls.handshake.type==2 && tls.handshake.version==0x0303 && tcp.srcport==8443' matches 3 frame(s), expected 3..∞ [claim: the appliance pins TLS 1.2 [cleartext field: ServerHello version]]
- PASS 'tls.handshake.type==11 && tcp.srcport==8443 && !(x509af.extension.id==2.5.29.17)' matches 3 frame(s), expected 3..∞ [claim: the appliance certificate is self-signed with no subjectAltName (OID 2.5.29.17) [cleartext field: Certificate]]
- PASS 'x509af.extension.id==2.5.29.17' matches 0 frame(s), expected 0..0 [claim: no certificate in the trace carries subjectAltName]
- PASS 'tls.record.content_type==23 && tcp.port==8443' matches 6 frame(s), expected 6..∞; 2 distinct source(s), expected >= 2 [claim: each request and response travels encrypted [record header: content type 23]]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode tls-nosni"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/tls-nosni.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 10 checks, PASS"]
  s6["out/tls-nosni.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe, built on python:3.12-slim-bookworm pinned by digest with dig, rdesktop, Xvfb and curl pinned to their Debian 12 versions), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat; a `servers` sidecar in the victim's namespace (debian:12-slim pinned by digest: BIND 9.18.49, xrdp 0.9.21.1, nginx-light 1.22.1, certificates without subjectAltName generated at build) for dns-cdn, rdp-tls and tls-nosni; the victim's nginx serves the http-exe-download page and stubs.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> tls-nosni`
- **Environment:** `MODE=tls-nosni`, `PCAP=tls-nosni`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:us26-improve-labs` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/tls-nosni.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | built from `generator-image/Dockerfile` | `python /lab/benign_noise.py client tls-nosni 198.51.100.162` |
| servers | built from `servers-image/Dockerfile` | `sh /lab/servers.sh tls-nosni` (network of `service:victim`) |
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

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`us26-improve-labs-benign`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> tls-nosni` with the copy as `<lab-dir>`. It regenerates `out/tls-nosni.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
