# Questions and Recommendations — ARP Spoofing Rule

## Q1: Which variant or stage to detect?
**Context**: The user described "one ARP request is answered by two replies with different MAC addresses for the same IP."
**Recommendation**: Detect the ARP reply spoofing variant — specifically, a host receiving two different MAC addresses for the same target IP in separate ARP reply packets within a short time window. This is ARP cache poisoning / reply spoofing.

## Q2: Target protocol/service and port?
**Context**: Not explicitly stated, but ARP is implied.
**Recommendation**: Protocol = ARP (EtherType 0x0806). ARP is a Layer 2 protocol — no port numbers. The MMT-DPI system should handle ARP at the link-layer level.

## Q3: Rule intent?
**Context**: Not specified.
**Recommendation**: `ATTACK` — match the attack traffic pattern directly (multiple ARP replies for same IP with different MACs).

## Q4: Thresholds (rate, count, time window)?
**Context**: Not specified.
**Recommendation**: Let the skill propose. I recommend:
- Count: ≥ 2 ARP replies within a 5-second window
- Condition: Same target IP, different destination MAC addresses in the replies

## Q5: Authorizations?
**Context**: User said "do NOT open a PR, do NOT push, do NOT file GitHub issues."
**Recommendation**: 
- Open PR: NO (user explicitly forbids)
- File mmt-dpi issue if DPI gap found: NO (user explicitly forbids)
- Proceed with local commits only.
