# Research notes: rule 25, false negative on IP ID 0

## Baseline

- Origin `fork`: github.com/montimage-projects/mmt-security at 1f4a603, `rules/25.ip_frag.xml` (the test bed's own file). The test-bed file defining property_id 25 and the audited original: `identical` (cmp).
- The report carries no `rule.xml`, so there is nothing to compare (`feedback-validation.txt`: RESULT VALID, 3 MISSING_EVIDENCE warnings).
- Engine: mmt-security 1.2.22 built from the test bed, MMT-DPI 1.10.2, in a Linux container (aarch64). The original compiles; the fixed rule compiles with -Werror.

## Reproduction

- Rung 1 (report): "misses the attack when the fragments carry IP ID 0". No counts, no capture.
- Rung 2: no traces shipped.
- Rung 3 (lab): the attack could not be captured. The Docker bridge between the lab's containers reassembles fragments (netfilter defragmentation) and drops overlapping datagrams, whatever the ID: 0 frames for both `attack-id0` and `attack-id8738` (`traces.md`). The benign lab capture worked.
- Rung 4 (stock checks): `25.ip_frag_overlap_reverse` gives 1 alert. No stock check holds an ID-0 fragment.
- Crafted: the stock attack with the ID set to 0 (`crafted-reverse-id0`) gives **0 alerts with the original** and 1 with the fixed rule. On the lab generator's attack shape (`crafted-labshape-id0`, 3 datagrams) the counts are 0 and 3. The miss is reproduced, on synthetic traces only.

## Root cause

Class: **logic** (a wrong proxy in the condition).

Event 1 of rule 25 is `ip.identification > 0 && ip.frag_offset > 0 && ip.src != ip.dst`. Event 2 keys the datagram on `ip.identification == ip.identification.1`. With ID 0, event 1 never matches, so no instance starts.

Why the guard is there. `git log -S'ip.identification' -- rules/25.ip_frag.xml rules/24.ip_frag.xml` finds two commits:
- b97e8ff "All rules" (2017): the guard is in the first version of the rule. That version's event 1 was `ip.identification > 0 && ip.mf_flag == 1 && ip.frag_offset >= 0`. The commit gives no reason.
- c090083 "fix: tcp/ip layer rules" (Montimage#31): changed event 1 to `ip.frag_offset > 0` so that a reversed overlap ending the datagram is seen, added the src/dst match and the payload-length test. It kept the guard.

The guard adds nothing to event 1: `ip.frag_offset > 0` already makes it a fragment. What it really did was protect event 2. Event 2 has no fragment test of its own. Any packet with the same identification, the same addresses, a lower offset and a long enough total length matches it, and an unfragmented packet has offset 0. Linux puts ID 0 on DF packets it sends without a per-socket counter; in `lab-benign-id0` those are the victim's SYN-ACKs. So a rule without the guard pairs an ID-0 fragment with the next ID-0 DF packet. Measured with candidate C1 (guard deleted, nothing else changed) on `crafted-benign-id0-df`: 3 alerts. Each alert's event_2 is the 228-byte DF packet, offset 0, ID 0 (`candidates.txt`). The guard was a cheap "this ID can belong to a fragmented datagram" proxy. It also hides every ID-0 attack.

A note on "absent attribute reads as 0": the engine does not evaluate an event on a message that lacks one of the event's attributes (`src/lib/rule_verif_engine.c`: `mmt_bit_is_contain(&message->hash, &engine->events_hash[event_id])`, skipped otherwise). The guard is therefore not an attribute-presence test. And MMT-DPI 1.10.2 exports ip.identification, ip.mf_flag and ip.frag_offset on every IPv4 packet, unfragmented ones included: 9 of 9 packets in `attribute-probe.txt`.

## The fix (C2)

- Event 1: drop `ip.identification > 0`. `ip.frag_offset > 0` stays as the fragment test.
- Event 2: add `(ip.mf_flag == 1) || (ip.frag_offset > 0)`, the explicit fragment test the guard stood in for. A lower-offset fragment is either a non-last fragment (MF=1) or a conflicting end of datagram (MF=0, offset > 0). `crafted-lower-mf0` covers the second case.
- Effect on nonzero IDs: a last fragment followed by an unfragmented packet reusing its ID no longer alerts. Original 1, fixed 0 on `crafted-idreuse-unfrag`. That pair is not an overlap, because no receiver merges a complete datagram into a reassembly queue. C3 (the fragment test only for ID 0) would keep that alert and was rejected (`candidates.txt`).
- Engine cost: event 2 needs one more attribute (ip.mf_flag), present on every IPv4 packet. Instances now also start on ID-0 fragments with a nonzero offset, which are rare.

## Brief expectations not borne out

- The triage expected the regression diff to move on the fragment checks and on 19.SQLI. Measured: no other rule's line changed, and rule 25's count is the same everywhere (only `25.ip_frag_overlap_reverse` alerts, 1 -> 1; its alert line gains `["ip.mf_flag",1]` in event_2). 19.SQLI does reuse ID 1 across its two datagrams, but its 8-byte first fragment cannot reach the previous datagram's offset 40, so neither version alerts. The stock suite has no ID-0 fragment, so removing the guard cannot change it.
- The lab brief expected unconnected DF UDP to carry ID 0 (the classic Linux behaviour). On the lab's kernel those datagrams carried nonzero IDs. The SYN-ACKs carried ID 0.

## Same guard in other rules (not changed here)

Rules 21, 22, 23, 24 and 75 start with the same `ip.identification > 0` and pair packets by `ip.identification == ip.identification.1`, so they miss ID-0 fragments the same way (not measured here). From reading their XML: in 22 and 24 the second event needs `ip.frag_offset > ip.frag_offset.1` with a fragment first, so the second packet is a fragment and dropping the guard should be enough; in 21 (second event `ip.frag_offset == 0`), 23 (`ip.frag_offset < ip.frag_offset.1`) and 75 (only a TTL difference) an unfragmented ID-0 packet would match the second event, so they need the same explicit fragment test as this fix. Each needs its own review: one complaint, one fix.
