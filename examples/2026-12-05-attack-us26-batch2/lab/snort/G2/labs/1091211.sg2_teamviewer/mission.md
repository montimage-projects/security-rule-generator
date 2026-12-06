# Mission: TeamViewer cleartext wire markers on TCP 5938, UDP 5938 and DNS (attack) vs look-alikes (benign), for Snort 3 rules
- Scope: TeamViewer remote-access traffic markers (T1219), crafted from public detector sources
- Consumer: snort-rule-generator (unattended, issue #91 batch 2 writer snort-G2): test_rule.sh --attack/--benign
- Protocol: TeamViewer over TCP 5938 and UDP 5938; DNS over UDP 53
- Standards: T1219 Remote Access Tools (attack.mitre.org/techniques/T1219/, fetched 2026-12-05)
- Method: ET Open 2008794/2008795 (keep-alive 17 24 1B 00 00), nDPI teamviewer.c (TCP 17 24 / 11 30; UDP bytes 11-12 = 17 24), ET Open 2060630 (*.teamviewer.com lookups) → only those bytes are reproduced; the rest is filler
- Tool modes: TeamViewer = TCP 5938 session — nDPI/ET; UDP 5938 (direct P2P) — nDPI; DNS lookup of TeamViewer servers — ET 2060630; HTTP/443 fallback — not traced: no public byte description beyond ET 2009475 DynGate UA (HTTP)
- Traces: attack-tcp.pcap — TCP 5938: 17 24 command headers, 17 24 1B 00 00 keep-alives, 11 30 data; rule 1091211 fires
- Traces: attack-udp.pcap — UDP 5938: 12 datagrams with 17 24 at bytes 11-12; rule 1091212 fires
- Traces: attack-dns.pcap — A lookups of master3/router7/ping3.teamviewer.com; rule 1091213 fires
- Traces: benign.pcap — TLS on 443, lookups of www.teamviewer.com and teamviewer.com.example.net, RTP-like UDP with 17 24 inside, HTTP on 5938; rules stay silent
- Generator: crafted — the TeamViewer client is proprietary, GUI-only and needs its Internet master servers (no runnable implementation in an isolated lab)
- Destination: this lab directory (named by the caller)
- Out of scope: TeamViewer session content (encrypted), TeamViewer over HTTP/HTTPS fallback

## Log
- 2026-12-05: snort-G2 batch-2 writer request → attack-tcp.pcap, attack-udp.pcap, attack-dns.pcap, benign.pcap
