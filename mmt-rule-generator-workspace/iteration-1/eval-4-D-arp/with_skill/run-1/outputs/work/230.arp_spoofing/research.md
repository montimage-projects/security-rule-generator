# Research — Rule 230: ARP Spoofing (Reply with Multiple MACs)

## Attack Overview
ARP spoofing (also called ARP cache poisoning) is a Layer 2 attack where an attacker sends forged ARP Reply packets to associate their own MAC address with a legitimate IP address on the network. This causes victims to send traffic to the attacker instead of the intended destination.

## Network-Observable Indicators

| # | Indicator | Source |
|---|---|---|
| 1 | **ARP operation code** = 2 (Reply) | RFC 826 §3 — ARP Reply messages carry op=2 |
| 2 | **Same target IP** (`arp.ar_tip`) across multiple ARP Reply packets within a short time window | RFC 826 §3 — the target IP field identifies the IP being mapped |
| 3 | **Different sender MAC** (`arp.ar_sha`) in those replies | The attack's core: attacker sends replies with their own MAC, possibly cycling through multiple MACs to avoid detection |
| 4 | **Sender IP** (`arp.ar_sip`) matches the **target IP** (`arp.ar_tip`) — the attacker claims ownership of the target IP | RFC 826 §3 — in a reply, sender and target IP fields both contain the IP being claimed |
| 5 | **EtherType** = 0x0806 (ARP) | IEEE 802.3 / RFC 826 |

## Evidence Plan

### Attack PCAP (Lab-generated)
- **Method**: Scapy script to craft ARP packets directly to a pcap file (no Docker needed)
- **Content**: 
  - 1 ARP Request (op=1) for a target IP
  - 2 ARP Replies (op=2) for the same target IP, each with a different sender MAC
  - All within a 5-second window
- **Tool**: Scapy `wrpcap()` — deterministic, no network needed

### Benign PCAP (Lab-generated)
- **Method**: Scapy script for normal ARP resolution
- **Content**: 1 ARP Request + 1 ARP Reply (op=2) for a target IP — standard ARP resolution
- **Tool**: Scapy `wrpcap()`

## Sources
- RFC 826 — "An Ethernet Address Resolution Protocol" (https://tools.ietf.org/html/rfc826)
- Wireshark ARP dissector documentation
- Existing MMT-DPI ARP attributes (proto_id=30, 23 attributes)
