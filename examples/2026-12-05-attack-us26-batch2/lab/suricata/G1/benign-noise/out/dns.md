# dns.pcap

<!-- Written by cyberlab 1.8.0 on 2026-12-05T20:39:40Z; regenerate with: cyberlab doc <lab> dns.pcap -->

Benign: AAAA and A lookups for 5 .invalid names against the lab resolver on the victim, every query answered NOERROR, and no other traffic.

| | |
|---|---|
| Mission | a shared library of noisy benign scenarios that attack missions attach as extra benign traces |
| Standards | none: benign behaviour evidence for false-positive tests, not an attack. |
| Lab | `benign-noise` |
| Origin | **lab capture** |
| Created | 2026-12-05T20:39:38Z |
| Frames | 20 (ether, pcap) |
| Duration | 0.801646 seconds (first packet 2026-12-05 20:39:23.426576 UTC) |
| Size | 2036 bytes |
| SHA-256 | `73dbb8045af2dfc076430b367cf669e0eda9f657678780ba9b6baf880c753ca9` |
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
  n0 -- "10 frames" --> n1
  n1 -- "10 frames" --> n0
  classDef attacker stroke:#d33,stroke-width:3px
  classDef victim stroke:#36c,stroke-width:3px
```

| Role | Address | MAC | Lab service (image) | Frames sent | Frames received | Known from |
|---|---|---|---|---|---|---|
| Client | `198.51.100.163` | `92:70:0d:96:62:e3` | `generator` (`python:3.12-slim`) | 10 | 10 | `Roles:` line in mechanism.md |
| Server | `198.51.100.162` | `2e:1a:fc:76:61:83` | `victim` (`nginx:1.27-alpine`) | 10 | 10 | `Roles:` line in mechanism.md |

## Standards

No CVE, CWE, CAPEC or ATT&CK entry applies: benign behaviour evidence for false-positive tests, not an attack.

**Method followed:** each scenario follows a documented OS, browser or protocol behaviour, cited per knob in mechanism.md (RFC 1122 4.2.3.6 and Chromium's Windows keep-alive delay, Microsoft KB 175523 Winsock retries, Chromium's per-host pool and the HTTP Archive median page, RFC 8305 DNS lookups, [MS-RDPBCGR] and [MS-CIFS] connection set-up, ZMap's one probe per port; for the second-pass tls-retry-reset-nat variant, the median home-network device count of Grover et al., IMC 2013, and RFC 3022 NAPT). The parameters are never tuned on the US26/CIC-IDS2018 evaluation captures, and any re-run of the montimage-projects/security-rule-generator#91 rules over these traces is reported as post-hoc.

## What it contains

- **Protocol:** HTTP/1.1 over TCP 80; TCP 443 (closed); DNS over UDP 53; RDP X.224 over TCP 3389; SMB1 over TCP 445; TCP SYN probes to 23, 445 and 3389.
- **Made for:** `montimage-projects/security-rule-generator` generator skills (mmt-, snort- and suricata-rule-generator), which pass each trace to `test_rule.sh` as an extra `--benign` trace so a rule must stay silent on it; the scenarios excluded for a rule's attack class go in as reported, non-gating traces (`references/mission.md` → *Benign scenario library*).
- **Mission scope:** benign background traffic that real networks carry and that rules tuned on tidy lab benign traces false-alarm on: Windows-style TCP keep-alives, HTTPS retries answered by resets, browser connection bursts, DNS lookups, inbound RDP and SMB sessions from the internet, internet port scanning, and HTTPS retries from several devices behind one home NAT router, all against one victim on an internal TEST-NET Docker network.

### Exchange

20 of 20 frames, in order, from `tshark -n`: dashed arrows are sent by the server, solid ones by everyone else.

```mermaid
sequenceDiagram
  participant p0 as Client<br/>198.51.100.163
  participant p1 as Server<br/>198.51.100.162
  p0->>p1: [1] 0.000 s DNS Standard query 0x1000 AAAA www.example.invalid
  p1-->>p0: [2] 0.000 s DNS Standard query response 0x1000 AAAA www.example.inval…
  p0->>p1: [3] 0.000 s DNS Standard query 0x1001 A www.example.invalid
  p1-->>p0: [4] 0.000 s DNS Standard query response 0x1001 A www.example.invalid …
  p0->>p1: [5] 0.200 s DNS Standard query 0x1002 AAAA cdn.example.invalid
  p1-->>p0: [6] 0.200 s DNS Standard query response 0x1002 AAAA cdn.example.inval…
  p0->>p1: [7] 0.200 s DNS Standard query 0x1003 A cdn.example.invalid
  p1-->>p0: [8] 0.201 s DNS Standard query response 0x1003 A cdn.example.invalid …
  p0->>p1: [9] 0.401 s DNS Standard query 0x1004 AAAA fonts.example.invalid
  p1-->>p0: [10] 0.401 s DNS Standard query response 0x1004 AAAA fonts.example.in…
  p0->>p1: [11] 0.401 s DNS Standard query 0x1005 A fonts.example.invalid
  p1-->>p0: [12] 0.401 s DNS Standard query response 0x1005 A fonts.example.inval…
  p0->>p1: [13] 0.601 s DNS Standard query 0x1006 AAAA api.example.invalid
  p1-->>p0: [14] 0.601 s DNS Standard query response 0x1006 AAAA api.example.inva…
  p0->>p1: [15] 0.601 s DNS Standard query 0x1007 A api.example.invalid
  p1-->>p0: [16] 0.601 s DNS Standard query response 0x1007 A api.example.invalid…
  p0->>p1: [17] 0.802 s DNS Standard query 0x1008 AAAA telemetry.example.invalid
  p1-->>p0: [18] 0.802 s DNS Standard query response 0x1008 AAAA telemetry.exampl…
  p0->>p1: [19] 0.802 s DNS Standard query 0x1009 A telemetry.example.invalid
  p1-->>p0: [20] 0.802 s DNS Standard query response 0x1009 A telemetry.example.i…
```

### Traffic over time

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#3b6fd1"}}}}%%
xychart-beta
  title "Frames per 0.05 s, all directions"
  x-axis "seconds since the first frame" ["0", "0.05", "0.1", "0.15", "0.2", "0.25", "0.3", "0.35", "0.4", "0.45", "0.5", "0.55", "0.6", "0.65", "0.7", "0.75", "0.8"]
  y-axis "frames"
  bar [4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4]
```

### Protocols

```mermaid
pie showData
  title Frames by protocol (the top layer of each frame)
  "DNS" : 20
```

<details>
<summary>tshark output: protocol hierarchy, conversations, first 40 packets</summary>

Protocol hierarchy (`tshark -qz io,phs`):

```text
eth                                      frames:20 bytes:1692
  ip                                     frames:20 bytes:1692
    udp                                  frames:20 bytes:1692
      dns                                frames:20 bytes:1692
```

IPv4 conversations (1, `tshark -qz conv,ip`):

```text
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
198.51.100.163       <-> 198.51.100.162            10 886 bytes      10 806 bytes      20 1692 bytes     0.000000000         0.8016
```

Packets (`tshark -n -r dns.pcap`):

```text
    1   0.000000 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1000 AAAA www.example.invalid
    2   0.000067 198.51.100.162 → 198.51.100.163 DNS 79 Standard query response 0x1000 AAAA www.example.invalid
    3   0.000120 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1001 A www.example.invalid
    4   0.000136 198.51.100.162 → 198.51.100.163 DNS 95 Standard query response 0x1001 A www.example.invalid A 198.51.100.162
    5   0.200299 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1002 AAAA cdn.example.invalid
    6   0.200447 198.51.100.162 → 198.51.100.163 DNS 79 Standard query response 0x1002 AAAA cdn.example.invalid
    7   0.200489 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1003 A cdn.example.invalid
    8   0.200622 198.51.100.162 → 198.51.100.163 DNS 95 Standard query response 0x1003 A cdn.example.invalid A 198.51.100.162
    9   0.400807 198.51.100.163 → 198.51.100.162 DNS 81 Standard query 0x1004 AAAA fonts.example.invalid
   10   0.400990 198.51.100.162 → 198.51.100.163 DNS 81 Standard query response 0x1004 AAAA fonts.example.invalid
   11   0.401033 198.51.100.163 → 198.51.100.162 DNS 81 Standard query 0x1005 A fonts.example.invalid
   12   0.401046 198.51.100.162 → 198.51.100.163 DNS 97 Standard query response 0x1005 A fonts.example.invalid A 198.51.100.162
   13   0.601215 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1006 AAAA api.example.invalid
   14   0.601278 198.51.100.162 → 198.51.100.163 DNS 79 Standard query response 0x1006 AAAA api.example.invalid
   15   0.601323 198.51.100.163 → 198.51.100.162 DNS 79 Standard query 0x1007 A api.example.invalid
   16   0.601338 198.51.100.162 → 198.51.100.163 DNS 95 Standard query response 0x1007 A api.example.invalid A 198.51.100.162
   17   0.801522 198.51.100.163 → 198.51.100.162 DNS 85 Standard query 0x1008 AAAA telemetry.example.invalid
   18   0.801590 198.51.100.162 → 198.51.100.163 DNS 85 Standard query response 0x1008 AAAA telemetry.example.invalid
   19   0.801632 198.51.100.163 → 198.51.100.162 DNS 85 Standard query 0x1009 A telemetry.example.invalid
   20   0.801646 198.51.100.162 → 198.51.100.163 DNS 101 Standard query response 0x1009 A telemetry.example.invalid A 198.51.100.162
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
  participant V as Lab resolver (responders)
  loop 5 names under .invalid
    W->>V: AAAA query
    V-->>W: NOERROR, no address
    W->>V: A query
    V-->>W: NOERROR, one address, TTL 300
  end
```

Ten queries from fresh source ports and ten answers, nothing else. Real capture.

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
  {"filter": "dns.flags.response==0 && ip.src==198.51.100.163 && udp.dstport==53", "min": 10, "claim": "5 names resolved, each with an AAAA and an A query (RFC 8305 section 3)"},
  {"filter": "dns.flags.response==0 && dns.qry.type==28", "min": 5, "claim": "an AAAA query per name"},
  {"filter": "dns.flags.response==0 && dns.qry.type==1", "min": 5, "claim": "an A query per name"},
  {"filter": "dns.flags.response==0", "distinct": "dns.qry.name", "min": 5, "claim": "5 distinct names"},
  {"filter": "dns.flags.response==1 && dns.flags.rcode==0 && ip.src==198.51.100.162", "min": 10, "claim": "the lab resolver answers every query with NOERROR"},
  {"filter": "dns.a==198.51.100.162", "min": 5, "claim": "each A query gets an address answer"},
  {"filter": "dns", "min": 20, "endpoints": 2, "claim": "queries and answers in both directions"},
  {"filter": "dns.qry.name && !(dns.qry.name matches \"\\\\.invalid$\")", "max": 0, "claim": "every queried name is under .invalid (safety rule 3)"},
  {"filter": "tcp", "max": 0, "claim": "the trace holds DNS only"},
  {"filter": "ip.src && !(ip.src==198.51.100.160/27)", "max": 0, "claim": "no source address outside the lab /27 appears (isolated network)"}
]
```

Result of the last `cyberlab verify` (`out/verify.json`): **PASS**

- PASS link type ether (Ethernet, Linux cooked or raw IP)
- PASS 20 frames (1..10000)
- PASS 'dns.flags.response==0 && ip.src==198.51.100.163 && udp.dstport==53' matches 10 frame(s), expected 10..∞ [claim: 5 names resolved, each with an AAAA and an A query (RFC 8305 section 3)]
- PASS 'dns.flags.response==0 && dns.qry.type==28' matches 5 frame(s), expected 5..∞ [claim: an AAAA query per name]
- PASS 'dns.flags.response==0 && dns.qry.type==1' matches 5 frame(s), expected 5..∞ [claim: an A query per name]
- PASS 'dns.flags.response==0' matches 10 frame(s) with 5 distinct dns.qry.name value(s), expected 5..∞ [claim: 5 distinct names]
- PASS 'dns.flags.response==1 && dns.flags.rcode==0 && ip.src==198.51.100.162' matches 10 frame(s), expected 10..∞ [claim: the lab resolver answers every query with NOERROR]
- PASS 'dns.a==198.51.100.162' matches 5 frame(s), expected 5..∞ [claim: each A query gets an address answer]
- PASS 'dns' matches 20 frame(s), expected 20..∞; 2 distinct source(s), expected >= 2 [claim: queries and answers in both directions]
- PASS 'dns.qry.name && !(dns.qry.name matches "\\.invalid$")' matches 0 frame(s), expected 0..0 [claim: every queried name is under .invalid (safety rule 3)]
- PASS 'tcp' matches 0 frame(s), expected 0..0 [claim: the trace holds DNS only]
- PASS 'ip.src && !(ip.src==198.51.100.160/27)' matches 0 frame(s), expected 0..0 [claim: no source address outside the lab /27 appears (isolated network)]

Lab checks at generation: isolation policy, running-lab isolation and teardown passed; the generator exited 0; tcpdump dropped 0 packet(s).

## How it was generated

```mermaid
flowchart LR
  s0["cyberlab run, mode dns"]
  s1["isolation policy checked#59; lab up on an internal network"]
  s2["generator sends the traffic#59; tcpdump captures it in the victim's namespace"]
  s3[("out/dns.pcap, 0 packets dropped")]
  s4["teardown checked: nothing left"]
  s5["verify against expect.json: 12 checks, PASS"]
  s6["out/dns.md"]
  s0 --> s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

- **Generator:** lab — the scenarios are timing, retry and handshake behaviour of real TCP stacks and servers, which a crafted trace cannot carry.
- **Server/client:** nginx:1.27-alpine victim; stdlib Python DNS, SMB and RDP responders on python:3.12-slim in the victim's network namespace; stdlib Python workstation (`generator`, with NET_RAW for the keep-alive probe), internet sources `internet-1`..`internet-3` and home devices `home-1`..`home-5` on python:3.12-slim; a home NAT router (`router`, iptables on alpine:3.20 pinned by digest, NET_ADMIN) for tls-retry-reset-nat.
- **Stand-ins:** 198.51.100.160/28 = HOME_NET (victim 198.51.100.162, workstation 198.51.100.163); 198.51.100.176/28 = internet sources (198.51.100.177-179) and the home router's outside address 198.51.100.180; 198.51.100.224/28 = the home LAN (router 198.51.100.225, home devices 198.51.100.226-230).
- **Command:** `cyberlab run <lab> dns`
- **Environment:** `MODE=dns`, `PCAP=dns`, `CYBERLAB_TIMEOUT=600`

Lab services (resolved `docker-compose.yml` for this mode; one internal network, no published ports):

| Service | Image or build | Runs |
|---|---|---|
| capture | `cyberlab/tools:local` | `tcpdump -Z root -i eth0 -B 32768 --immediate-mode -U -w /cap/dns.pcap tcp or udp port 53 or icmp` (network of `service:victim`) |
| generator | `python:3.12-slim` | `python /lab/benign_noise.py client dns 198.51.100.162` |
| home-1 | `python:3.12-slim` | `python /lab/benign_noise.py home dns 198.51.100.225 home-1` |
| home-2 | `python:3.12-slim` | `python /lab/benign_noise.py home dns 198.51.100.225 home-2` |
| home-3 | `python:3.12-slim` | `python /lab/benign_noise.py home dns 198.51.100.225 home-3` |
| home-4 | `python:3.12-slim` | `python /lab/benign_noise.py home dns 198.51.100.225 home-4` |
| home-5 | `python:3.12-slim` | `python /lab/benign_noise.py home dns 198.51.100.225 home-5` |
| internet-1 | `python:3.12-slim` | `python /lab/benign_noise.py internet dns 198.51.100.162 internet-1` |
| internet-2 | `python:3.12-slim` | `python /lab/benign_noise.py internet dns 198.51.100.162 internet-2` |
| internet-3 | `python:3.12-slim` | `python /lab/benign_noise.py internet dns 198.51.100.162 internet-3` |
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

Generator output (last 1 lines of [`dns.generator.log`](dns.generator.log)):

```text
generator: 10 DNS answer(s) for 5 name(s)
```

## How to reproduce

1. Install Docker with Compose v2 and the cyberlab skill (version 1.8.0) from https://github.com/montimage-projects/cyberlab, then build its tools image: `cyberlab build`.
2. Copy this lab directory (`benign-noise`) with the input files listed above; check their sha256. `mission.md` and `expect.json` come with it.
3. Run `cyberlab run <lab-dir> dns` with the copy as `<lab-dir>`. It regenerates `out/dns.pcap` and verifies it against `expect.json`; it ends with `RESULT PASS` when the new trace shows what this one shows.

**What "the same" means for a lab capture.** A rerun gives an equivalent trace, not the same file: timestamps, TCP initial sequence numbers, client ports, the addresses Docker assigns (addresses pinned in `docker-compose.yml` stay the same) and the server's own timing change on every run, so the sha256 will differ. The rerun is equivalent when the expectations above pass and the packet list shows the same exchange (same messages, same order, same counts).

To get closer to the original:

- Use the same image versions. Pull by the registry digests in *Images at generation* (`image: name@sha256:…`) instead of a tag that may have moved.
- Built images (`build:`) are rebuilt from their Dockerfiles. Packages installed without a version (apk, apt, pip) can resolve to newer releases: pin them, or reuse the base image digests above.
- Run on the same CPU architecture: arm64 and amd64 hosts pull different image variants.
