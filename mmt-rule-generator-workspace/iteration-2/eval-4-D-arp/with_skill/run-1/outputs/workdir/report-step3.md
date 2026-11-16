◆ Step 3 — Design
··································································
  Explanation:       √ pass — 3-sentence plain-words attack description — research.md
  Design approved:   √ pass — unattended, recommendation accepted — design table below
  Result:    PASS

## Detection Design

| Event | Packet | Condition | Link | Window |
|-------|--------|-----------|------|--------|
| 1 | ARP Request | arp.ar_op == 1 | context | — |
| 2 | ARP Reply A | arp.ar_op == 2, arp.ar_tip == arp.ar_tip.1 | ties to event 1's target IP | within 10s |
| 3 | ARP Reply B | arp.ar_op == 2, arp.ar_tip == arp.ar_tip.1, arp.ar_sha != arp.ar_sha.2 | ties to event 1's target IP, different MAC from event 2 | within 10s of event 1 |

**Rule type**: ATTACK
**Type**: COMPUTE (single-packet alert — each duplicate MAC reply triggers independently)

**False-positive risks**:
- Legitimate MAC failover: In environments with MAC migration (VM migration, link aggregation), the same IP may briefly respond with a different MAC. Mitigation: the 10-second window and the fact that both replies must target the same ARP request's ar_tip reduces FP risk.
- ARP scan responses: An ARP scan (like in the existing pcap) generates many unique request/reply pairs. Our rule requires the SAME ar_tip in both replies, so scan traffic won't trigger.

**Design choice (threshold)**: 2 different MACs within 10 seconds for the same ar_tip. This is a low threshold to catch even a single spurious reply.
