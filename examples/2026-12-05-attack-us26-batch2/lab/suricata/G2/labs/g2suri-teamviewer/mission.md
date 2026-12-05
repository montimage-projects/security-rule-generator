# Mission: synthetic TeamViewer TCP/UDP 5938 framing for a blind Suricata 7 rule test (issue #91 batch 2, writer suricata-G2)
- Scope: TeamViewer client/server framing on TCP and UDP 5938, crafted from public detection sources, for suricata-rule-generator
- Consumer: suricata-rule-generator (unattended, writer suricata-G2) replays the traces in Suricata 7.0.17
- Protocol: TeamViewer over TCP 5938 (tcp:port=5938) and UDP 5938 (udp:dport=5938)
- Standards: T1219 Remote Access Tools (attack.mitre.org/techniques/T1219/)
- Method: nDPI src/lib/protocols/teamviewer.c (TCP payload starts 17 24; UDP payload[0]=0, payload[11..12]=17 24) and ET Open sid 2008794/2008795 (keep-alive 17 24 1B 00 00) → only those documented bytes, the rest filler
- Tool modes: TeamViewer = TCP/UDP 5938 (traced, synthetic); TCP 443 / 80 fallback — not traced: no documented framing for them in the sources fetched
- Traces: attack-tcp.pcap — TCP 5938: three keep-alives each way
- Traces: attack-udp.pcap — UDP 5938: four datagrams with the marker at bytes 11-12
- Traces: benign-tcp.pcap — TLS-looking exchange, no marker
- Traces: benign-udp.pcap — UDP 5938 without the marker
- Generator: crafted — TeamViewer is closed-source, needs its cloud (master*.teamviewer.com) and has no Linux headless build usable in an offline lab
- Destination: ~/experiments/attack-us26-b2/rulegen/suricata-G2/labs/g2suri-teamviewer (named by the writer)
- Out of scope: the real client; TLS/HTTP fallback transports

## Log
- 2026-12-05: initial crafted traces
