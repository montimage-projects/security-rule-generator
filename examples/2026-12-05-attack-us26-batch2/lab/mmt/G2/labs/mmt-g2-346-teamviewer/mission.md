# Mission: TeamViewer as an alternate C2 channel over TCP and UDP (crafted from public byte signatures), plus benign TLS, HTTP, DNS and a UDP media stream
- Scope: TeamViewer client traffic (TCP 5938 / fallback 443 and 80, UDP 5938 and peer-to-peer UDP, DNS lookups of its servers), for mmt-security rules
- Consumer: mmt-rule-generator (issue #91 batch 2, writer mmt-G2): test_rule.sh --attack/--benign for rules 346, 347, 348
- Protocol: TeamViewer over TCP 5938/443/80 and UDP 5938/dynamic; DNS over UDP 53
- Standards: T1219 Remote Access Tools (attack.mitre.org, fetched 2026-12-05)
- Method: T1219 (legitimate remote access tool as C2) → the byte values nDPI teamviewer.c, ET Open 2008794/2008795/2009475/2060630 and the TeamViewer KB document, behind real headers
- Tool modes: TeamViewer = TCP 5938 — TeamViewer KB; TCP 443 / 80 fallback — TeamViewer KB; UDP 5938 and P2P UDP — TeamViewer KB, nDPI; encrypted session content — not traced: unknown bytes
- Traces: tv-tcp.pcap — TCP 5938 and 443 sessions with 0x17 0x24 / 0x11 0x30 messages and keep-alives, a DynGate HTTP request, master/router DNS lookups; rule 346: 0x17 0x24 TCP message on 5938 or 4 on another port, or DynGate UA; fires; rule 348 fires
- Traces: tv-udp.pcap — UDP 5938 and P2P UDP datagrams with 0x17 0x24 at offset 11, master/router DNS lookups; rule 347 fires; rule 348 fires
- Traces: benign.pcap — TLS on 443, HTTP on 80, DNS for www.teamviewer.com and other names, 300 RTP-like UDP datagrams; rules 346-348 stay silent
- Generator: crafted — no runnable TeamViewer implementation in a lab (proprietary GUI client that needs TeamViewer's servers); field-level rules only
- Destination: this directory (writer work dir on the DGX)
- Out of scope: real TeamViewer timing, encrypted payload content, TLS SNI

## Log
- 2026-12-05: issue #91 batch 2 → tv-tcp.pcap, tv-udp.pcap, benign.pcap
