# tls-retry-reset-nat.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T23:57:25Z; regenerate with: cyberlab doc <lab> tls-retry-reset-nat.pcap -->

Benign: 5 home devices behind one NAT router each run the tls-retry-reset workstation behaviour from one shared start instant, so the victim sees 30 SYNs to its closed port 443 from the router's one address answered by 30 RST/ACK with SEQ=0, three times 3 s apart, 90 in total; the generator sends nothing. Second-pass variant, designed after the first post-hoc replay.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-05T23:57:23Z |
| Frames | 180 (ether, pcap) |
| Duration | 6.001762 seconds (first packet 2026-12-05 23:57:02.634667 UTC) |
| Size | 14424 bytes |
| SHA-256 | `9ca2a98ae8981ef83031d6d39185cdd0b6493de0ed14ea40256bcd33a00b2d25` |
| Verification | PASS against `expect.json` |
| cyberlab | 1.8.0 |

## Who is who

**Client `198.51.100.180`** talks to **Server `198.51.100.162`** (lab service `victim`, `nginx:1.27-alpine`). The capture ran in the victim's network namespace: the trace shows the traffic as the victim saw it.

```mermaid
flowchart LR
  subgraph net["lab network: internal, no route out"]
    n0["Client<br/>198.51.100.180"]
    n1["Server<br/>198.51.100.162<br/>service victim<br/>nginx:1.27-alpine"]
  end
  n0 -- "90 frames" --> n1
  n1 -- "90 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.180` | `d6:36:ad:4e:22:cd` | — | 90 | 90 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `06:48:94:ac:37:a5` | `victim` (`nginx:1.27-alpine`) | 90 | 90 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.
- **Requested:** 2026-12-04: tls-retry-reset-nat, a second-pass variant designed after the first post-hoc replay of the #91 rules (issue #61); no first-pass default changed

### Exchange

30 of 180 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.180
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s TCP 35801 → 443 [SYN]
  p1-->>p0: [2] 0.000 s TCP 443 → 35801 [RST, ACK]
  p0->>p1: [3] 0.000 s TCP 37179 → 443 [SYN]
  p1-->>p0: [4] 0.000 s TCP 443 → 37179 [RST, ACK]
  p0->>p1: [5] 0.000 s TCP 59127 → 443 [SYN]
  p1-->>p0: [6] 0.000 s TCP 443 → 59127 [RST, ACK]
  p0->>p1: [7] 0.000 s TCP 53581 → 443 [SYN]
  p1-->>p0: [8] 0.000 s TCP 443 → 53581 [RST, ACK]
  p0->>p1: [9] 0.000 s TCP 32915 → 443 [SYN]
  p1-->>p0: [10] 0.000 s TCP 443 → 32915 [RST, ACK]
  p0->>p1: [11] 0.000 s TCP 33273 → 443 [SYN]
  p1-->>p0: [12] 0.000 s TCP 443 → 33273 [RST, ACK]
  p0->>p1: [13] 0.000 s TCP 57323 → 443 [SYN]
  p1-->>p0: [14] 0.000 s TCP 443 → 57323 [RST, ACK]
  p0->>p1: [15] 0.000 s TCP 58915 → 443 [SYN]
  p1-->>p0: [16] 0.000 s TCP 443 → 58915 [RST, ACK]
  p0->>p1: [17] 0.000 s TCP 50475 → 443 [SYN]
  p1-->>p0: [18] 0.000 s TCP 443 → 50475 [RST, ACK]
  p0->>p1: [19] 0.000 s TCP 40015 → 443 [SYN]
  p1-->>p0: [20] 0.000 s TCP 443 → 40015 [RST, ACK]
  p0->>p1: [21] 0.001 s TCP 52901 → 443 [SYN]
  p1-->>p0: [22] 0.001 s TCP 443 → 52901 [RST, ACK]
  p0->>p1: [23] 0.001 s TCP 44353 → 443 [SYN]
  p0->>p1: [24] 0.001 s TCP 33591 → 443 [SYN]
  p1-->>p0: [25] 0.001 s TCP 443 → 33591 [RST, ACK]
  p1-->>p0: [26] 0.001 s TCP 443 → 44353 [RST, ACK]
  p0->>p1: [27] 0.001 s TCP 40939 → 443 [SYN]
  p1-->>p0: [28] 0.001 s TCP 443 → 40939 [RST, ACK]
  p0->>p1: [29] 0.001 s TCP 37989 → 443 [SYN]
  p1-->>p0: [30] 0.001 s TCP 443 → 37989 [RST, ACK]
  Note over p0,p1: 150 more frame(s) not drawn
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.5 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.5", "1", "1.5", "2", "2.5", "3", "3.5", "4", "4.5", "5", "5.5", "6"]
  y-axis "frames"
  bar [60, 0, 0, 0, 0, 0, 60, 0, 0, 0, 0, 0, 60]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "TCP" : 180
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:180 bytes:11520
  ip                                     frames:180 bytes:11520
    tcp                                  frames:180 bytes:11520
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.180       <-> 198.51.100.162            90 4860 bytes      90 6660 bytes     180 11 kB         0.000000000         6.0018
```

Packets (first 40 of 180) (`tshark -n -r tls-retry-reset-nat.pcap`):

```text
    1   0.000000 198.51.100.180 → 198.51.100.162 TCP 74 35801 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3258013328 TSecr=0 WS=1024
    2   0.000014 198.51.100.162 → 198.51.100.180 TCP 54 443 → 35801 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    3   0.000016 198.51.100.180 → 198.51.100.162 TCP 74 37179 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3196692481 TSecr=0 WS=1024
    4   0.000020 198.51.100.162 → 198.51.100.180 TCP 54 443 → 37179 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    5   0.000039 198.51.100.180 → 198.51.100.162 TCP 74 59127 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3196692482 TSecr=0 WS=1024
    6   0.000047 198.51.100.162 → 198.51.100.180 TCP 54 443 → 59127 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    7   0.000140 198.51.100.180 → 198.51.100.162 TCP 74 53581 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=668134834 TSecr=0 WS=1024
    8   0.000163 198.51.100.162 → 198.51.100.180 TCP 54 443 → 53581 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
    9   0.000176 198.51.100.180 → 198.51.100.162 TCP 74 32915 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=668134834 TSecr=0 WS=1024
   10   0.000198 198.51.100.162 → 198.51.100.180 TCP 54 443 → 32915 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   11   0.000318 198.51.100.180 → 198.51.100.162 TCP 74 33273 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2354429959 TSecr=0 WS=1024
   12   0.000325 198.51.100.162 → 198.51.100.180 TCP 54 443 → 33273 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   13   0.000386 198.51.100.180 → 198.51.100.162 TCP 74 57323 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1833265182 TSecr=0 WS=1024
   14   0.000413 198.51.100.162 → 198.51.100.180 TCP 54 443 → 57323 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   15   0.000416 198.51.100.180 → 198.51.100.162 TCP 74 58915 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=668134834 TSecr=0 WS=1024
   16   0.000429 198.51.100.162 → 198.51.100.180 TCP 54 443 → 58915 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   17   0.000442 198.51.100.180 → 198.51.100.162 TCP 74 50475 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3258013329 TSecr=0 WS=1024
   18   0.000448 198.51.100.162 → 198.51.100.180 TCP 54 443 → 50475 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   19   0.000475 198.51.100.180 → 198.51.100.162 TCP 74 40015 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2354429959 TSecr=0 WS=1024
   20   0.000483 198.51.100.162 → 198.51.100.180 TCP 54 443 → 40015 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   21   0.000517 198.51.100.180 → 198.51.100.162 TCP 74 52901 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2354429959 TSecr=0 WS=1024
   22   0.000538 198.51.100.162 → 198.51.100.180 TCP 54 443 → 52901 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   23   0.000556 198.51.100.180 → 198.51.100.162 TCP 74 44353 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1833265182 TSecr=0 WS=1024
   24   0.000560 198.51.100.180 → 198.51.100.162 TCP 74 33591 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=668134834 TSecr=0 WS=1024
   25   0.000565 198.51.100.162 → 198.51.100.180 TCP 54 443 → 33591 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   26   0.000565 198.51.100.162 → 198.51.100.180 TCP 54 443 → 44353 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   27   0.000586 198.51.100.180 → 198.51.100.162 TCP 74 40939 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1833265182 TSecr=0 WS=1024
   28   0.000594 198.51.100.162 → 198.51.100.180 TCP 54 443 → 40939 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   29   0.000697 198.51.100.180 → 198.51.100.162 TCP 74 37989 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3196692482 TSecr=0 WS=1024
   30   0.000707 198.51.100.162 → 198.51.100.180 TCP 54 443 → 37989 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   31   0.000736 198.51.100.180 → 198.51.100.162 TCP 74 55607 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=2354429959 TSecr=0 WS=1024
   32   0.000739 198.51.100.162 → 198.51.100.180 TCP 54 443 → 55607 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   33   0.000746 198.51.100.180 → 198.51.100.162 TCP 74 36285 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3258013329 TSecr=0 WS=1024
   34   0.000750 198.51.100.180 → 198.51.100.162 TCP 74 57301 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3196692482 TSecr=0 WS=1024
   35   0.000751 198.51.100.162 → 198.51.100.180 TCP 54 443 → 36285 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   36   0.000753 198.51.100.180 → 198.51.100.162 TCP 74 43619 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3258013329 TSecr=0 WS=1024
   37   0.000753 198.51.100.162 → 198.51.100.180 TCP 54 443 → 57301 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   38   0.000756 198.51.100.162 → 198.51.100.180 TCP 54 443 → 43619 [RST, ACK] Seq=1 Ack=1 Win=0 Len=0
   39   0.000882 198.51.100.180 → 198.51.100.162 TCP 74 54581 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=3258013330 TSecr=0 WS=1024
   40   0.000886 198.51.100.180 → 198.51.100.162 TCP 74 47777 → 443 [SYN] Seq=0 Win=64240 Len=0 MSS=1460 SACK_PERM TSval=1833265183 TSecr=0 WS=1024
… 140 more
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
  participant H as Home devices (home-1..5)
  participant R as Home NAT router
  participant V as Server, port 443 closed
  Note over H: all 5 start at one instant
  loop 6 sockets on each device, 30 in parallel
    loop 3 SYNs from the same local port, 3 s apart
      H->>R: SYN to the server
      R->>V: SYN to 443 from 198.51.100.180
      V-->>R: RST/ACK, SEQ 0
      R-->>H: RST/ACK
    end
  end
```

Five tls-retry-reset workstations behind one home router (second-pass variant, above); the trace shows them only as the router's lab-side address 198.51.100.180, the client named in Roles. The victim sees one address, 198.51.100.180, open 30 connection attempts at once and get 30 resets, three times, 3 s apart: 90 RST/ACK to one destination. The home LAN is internal and Docker drops a frame addressed outside a bridge's subnet, so the devices address the server as 198.51.100.225, the router's home-side address, which the router DNATs to the victim's :443 before MASQUERADE; on the lab network this is the same traffic a home router produces. Real capture.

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
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443", "min": 90, "claim": "5 home devices behind the NAT, each POOL_CONNECTIONS=6 HTTPS connection attempts sending the SYN 1+SYN_RETRIES=3 times, all from the router's one address"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443", "per": "tcp.srcport", "min": 3, "max": 3, "claim": "each device retries the SYN from the same local port after each RST/ACK (KB 175523), and the router keeps one translated port per attempt"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443", "distinct": "tcp.srcport", "min": 30, "claim": "30 parallel connection attempts: 6 pooled sockets on each of the 5 devices"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==443", "distinct": "ip.src", "max": 1, "claim": "every attempt reaches the victim from one address: the router's MASQUERADE hides the 5 devices"},
  {"filter": "tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==443 && ip.dst==198.51.100.180", "min": 90, "claim": "RFC 9293 3.10.7.1: the closed port answers every SYN with RST/ACK, SEQ=0, all to the router's address"},
  {"filter": "tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==443 && ip.dst==198.51.100.180", "window": 1, "min": 30, "claim": "the 5 devices start together (the aligned case): their 30 first SYNs are refused within 1 s"},
  {"filter": "tcp.flags.syn==1 && tcp.flags.ack==1 && tcp.srcport==443", "max": 0, "claim": "port 443 stays closed: no handshake completes"},
  {"filter": "ip.src==198.51.100.163", "max": 0, "claim": "the generator only coordinates and sends nothing"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network; the home LAN 198.51.100.224/28 stays behind the NAT)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 180 frames (1..10000)
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443' matches 90 frame(s), expected 90..∞ [claim: 5 home devices behind the NAT, each POOL_CONNECTIONS=6 HTTPS connection attempts sending the SYN 1+SYN_RETRIES=3 times, all from the router's one address]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443' matches 90 frame(s) over 30 tcp.srcport value(s), 3..3 per value, expected every value in 3..3 [claim: each device retries the SYN from the same local port after each RST/ACK (KB 175523), and the router keeps one translated port per attempt]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && ip.src==198.51.100.180 && tcp.dstport==443' matches 90 frame(s) with 30 distinct tcp.srcport value(s), expected 30..∞ [claim: 30 parallel connection attempts: 6 pooled sockets on each of the 5 devices]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==443' matches 90 frame(s) with 1 distinct ip.src value(s), expected 0..1 [claim: every attempt reaches the victim from one address: the router's MASQUERADE hides the 5 devices]
- PASS 'tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==443 && ip.dst==198.51.100.180' matches 90 frame(s), expected 90..∞ [claim: RFC 9293 3.10.7.1: the closed port answers every SYN with RST/ACK, SEQ=0, all to the router's address]
- PASS 'tcp.flags.reset==1 && tcp.flags.ack==1 && tcp.seq_raw==0 && ip.src==198.51.100.162 && tcp.srcport==443 && ip.dst==198.51.100.180' matches 90 frame(s), at most 30 in any 1 s window, expected 30..∞ in 1 s [claim: the 5 devices start together (the aligned case): their 30 first SYNs are refused within 1 s]
- PASS 'tcp.flags.syn==1 && tcp.flags.ack==1 && tcp.srcport==443' matches 0 frame(s), expected 0..0 [claim: port 443 stays closed: no handshake completes]
- PASS 'ip.src==198.51.100.163' matches 0 frame(s), expected 0..0 [claim: the generator only coordinates and sends nothing]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network; the home LAN 198.51.100.224/28 stays behind the NAT)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode tls-retry-reset-nat"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/tls-retry-reset-nat.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 11 checks, PASS"]
  s6["out/tls-retry-reset-nat.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> tls-retry-reset-nat`
- **Environment:** `MODE=tls-retry-reset-nat`, `PCAP=tls-retry-reset-nat`, `CYBERLAB_TIMEOUT=300`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/tls-retry-reset-nat.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client tls-retry-reset-nat 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home tls-retry-reset-nat 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home tls-retry-reset-nat 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home tls-retry-reset-nat 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home tls-retry-reset-nat 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home tls-retry-reset-nat 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet tls-retry-reset-nat 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet tls-retry-reset-nat 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet tls-retry-reset-nat 198.51.100.162 internet-3` |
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

Generator output (last 2 lines of [`tls-retry-reset-nat.generator.log`](tls-retry-reset-nat.generator.log)):

```text
generator: home devices start at 1796515022.633
generator: all home devices finished (tls-retry-reset-nat); the generator sent nothing
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> tls-retry-reset-nat` with the copy as `<lab-dir>`. It regenerates `out/tls-retry-reset-nat.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
