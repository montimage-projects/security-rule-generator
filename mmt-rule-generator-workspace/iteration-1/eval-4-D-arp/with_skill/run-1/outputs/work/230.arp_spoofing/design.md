# Detection Design — Rule 230: ARP Spoofing (Reply with Multiple MACs)

## 1. The Attack in Plain Words
An ARP spoofing attack occurs when an attacker sends fake ARP reply messages claiming that a specific IP address belongs to their own MAC address. When a victim receives multiple ARP replies for the same IP but with different MAC addresses, it means someone is trying to poison the victim's ARP cache. The victim will start sending traffic to the wrong destination, allowing the attacker to intercept or modify the traffic.

## 2. Detection Design

| Event | Packet | Condition | Time Window |
|---|---|---|---|
| 1 (Context) | Any ARP packet | `arp.ar_op == 1` (ARP Request) — establishes the target IP being queried | Start of instance |
| 2 (Trigger) | ARP Reply packets | `arp.ar_op == 2` AND `arp.ar_tip == arp.ar_tip.1` (same target IP) AND `arp.ar_sip == arp.ar_tip.1` (sender claims the target IP) — within 5 seconds of event 1 | ≤ 5s after event 1 |
| 3 (Trigger) | Additional ARP Reply | `arp.ar_op == 2` AND `arp.ar_tip == arp.ar_tip.1` AND `arp.ar_sip == arp.ar_tip.1` AND `arp.ar_sha != arp.ar_sha.1` (different sender MAC than previous reply) — within 5 seconds of event 1 | ≤ 5s after event 1 |

### Rule Type: `ATTACK`
### Design Approach
- **Event 1**: ARP Request — identifies the target IP being queried
- **Event 2**: First ARP Reply for that target IP — establishes the "expected" MAC
- **Event 3**: Second ARP Reply for the same target IP with a DIFFERENT sender MAC — this is the spoofing indicator

### False-Positive Risks
1. **Network migration**: A legitimate device changes its MAC address (e.g., NIC replacement). Mitigation: 5-second window is short enough that most migrations are noticed separately.
2. **Dual-homed hosts**: A host with two interfaces on the same subnet. Mitigation: the `arp.ar_sip == arp.ar_tip.1` condition ensures only replies claiming the queried IP trigger the rule.
3. **Multiple ARP replies in normal ARP negotiation**: Some implementations send redundant replies. Mitigation: the different-MAC condition filters this out.

### Open Decisions (Recommended)
| Decision | Recommendation |
|---|---|
| Time window | 5 seconds — short enough to catch active poisoning, long enough for normal network activity |
| Count threshold | ≥ 2 replies with different MACs — the minimum to detect spoofing |
| Alert on | Event 3 (the conflicting reply) — this is the smoking gun |
