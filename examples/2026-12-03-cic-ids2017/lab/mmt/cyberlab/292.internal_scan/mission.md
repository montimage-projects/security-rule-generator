# Mission: an internal host scanning every internal client (nmap ARP discovery, SYN and connect scans), and a normal LAN client, for MMT rules 292-294
- Scope: network and port scanning from one internal host against the hosts of its own LAN, for mmt-security rules (issue #90, CIC-IDS2017 Thursday Infiltration, last stage)
- Consumer: mmt-rule-generator (issue #90 CIC-IDS2017 benchmark, blind writer): test_rule.sh --attack/--benign for rules 292 (port scan), 293 (resets from many hosts), 294 (ARP sweep); probe_attrs.sh on tcp.flags tcp.dest_port arp.ar_op arp.ar_sip arp.ar_tip
- Protocol: ARP, TCP (any port), on one Ethernet LAN with RFC 1918 addresses (the Docker network)
- Standards: T1046 Network Service Discovery, T1018 Remote System Discovery (attack.mitre.org, fetched 2026-12-03); CAPEC-300 Port Scanning, CAPEC-287 TCP SYN Scan, CAPEC-292 Host Discovery (capec.mitre.org, fetched 2026-12-03); no CVE
- Method: nmap reference guide (host discovery: ARP ping on a local Ethernet network; port scanning: -sS, -sT) and CAPEC-292/287 → real nmap 7.95: -sn of the /24, -sS -T4 --top-ports 100 of every live address, -sT -T4 -p 1-150 of four of them. Departure: the "all internal clients" are one container holding 17 addresses (its own and 16 aliases), so every live address has the same MAC
- Tool modes: nmap = ARP host discovery (-sn on a LAN), SYN scan (-sS), connect scan (-sT) — nmap reference guide; UDP, FIN/Xmas/NULL scans, OS detection — not traced: not named by the attack description
- Traces: attack.pcap — 538 ARP requests for the 256 addresses of the /24 within ~2 s, SYN probes to 227 distinct ports across 17 live addresses (top 100 per host), resets from every scanned address; rule 292: 20 distinct ports per host pair in 5 s, fires (once per host); rule 293: 10 refusing hosts per receiver in 10 s, fires; rule 294: 30 ARP targets per sender in 5 s, fires
- Traces: benign.pcap — page loads from three internal web servers, three refused connections to one closed port, two pings, ARP for 4 addresses; rules 292-294 stay silent
- Generator: lab — window and threshold rules need a real scanner's pacing
- Server/client: alpine:3.20 + nmap 7.95 + python3 + iproute2 (built lab-image) for both the scanner (generator) and the clients (victim: services.py on 22, 80, 135, 139, 445, 3389)
- Destination: ~/experiments/cic-ids2017-rulegen/mmt/labs/292.internal_scan (named by the requester); pcaps copied to lab/mmt/pcap/ of the example bundle
- Out of scope: scans across routers (no ARP), slow scans, IPv6

## Log
- 2026-12-03: issue #90 Infiltration internal scan rules 292-294 → attack.pcap, benign.pcap
