# Research: ARP Spoofing — Duplicate MAC Reply

## Attack Description
ARP spoofing (ARP poisoning) is a layer-2 attack where an attacker sends forged ARP replies to associate their MAC address with a legitimate IP address on the network. The specific variant described: a single ARP request for an IP receives two ARP replies with different MAC addresses — one legitimate, one forged by the attacker.

## Network-Observable Indicators

| # | Indicator | Source |
|---|-----------|--------|
| 1 | Protocol: ARP (ethertype 0x0806) | RFC 826 |
| 2 | ARP operation: Request (op=1) followed by Replies (op=2) | RFC 826 |
| 3 | Target IP (ar_tip): same value in both replies | RFC 826 |
| 4 | Sender MAC (ar_sha): different values in the two replies | RFC 826 |
| 5 | Sender IP (ar_sip): different values in the two replies (attacker's IP) | RFC 826 |
| 6 | Target MAC (ar_tha): same (broadcast ff:ff:ff:ff:ff:ff in request, or requester's MAC in reply) | RFC 826 |
| 7 | Time window: replies arrive within seconds of each other | Wireshark ARP spoofing examples |

## Evidence Plan
- **Evidence pcap**: Does not exist in this repo. The existing `check/pcap/4.5.arp_spoof.pcap` contains an ARP scan (many requests to different IPs), not the duplicate-reply spoofing pattern. Will generate a lab pcap using Scapy.
- **Benign pcap**: The existing `check/pcap/4.5.arp_spoof.pcap` contains normal ARP traffic (requests + legitimate replies) and can serve as benign traffic for the ARP protocol.
- **Lab generation**: Scapy offline pcap (deterministic, no Docker needed).

## References
- RFC 826 — "An Ethernet Address Resolution Protocol"
- Wireshark ARP documentation — https://wiki.wireshark.org/ARP
- MITRE ATT&CK T1557.001 — ARP Spoofing
