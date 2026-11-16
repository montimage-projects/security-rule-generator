# Attack Brief — Rule 230

## Classification
Plain text description of an ARP spoofing attack.

## Attack Brief (Confirmed)
**Attack**: ARP Spoofing (Reply Spoofing / ARP Cache Poisoning)
**Description**: An attacker sends multiple ARP Reply packets in response to a single ARP Request (or gratuitous ARP), each claiming a different MAC address for the same target IP address. This causes the victim host to update its ARP cache with incorrect MAC-to-IP mappings, enabling man-in-the-middle (MitM) traffic interception.

## Decisions
| Decision | Value |
|---|---|
| Variant | ARP reply spoofing — multiple MACs for same target IP |
| Protocol | ARP (EtherType 0x0806), Layer 2 |
| Rule Intent | ATTACK |
| Threshold | ≥ 2 ARP replies for same target IP with different destination MACs within 5 seconds |
| PR Open | No (user forbids) |
| Issue Filed | No (user forbids) |

## Evidence Plan
- **Attack pcap**: Will be generated via lab traffic (references/lab-traffic.md)
- **Benign pcap**: Standard ARP traffic (single reply per request) — will be generated via lab traffic
