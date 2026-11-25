# Brief: rule 25 review (false negative, IP ID 0)

- **Rule:** 25, `rules/25.ip_frag.xml`, "Overlapping unordered IP fragmentation". Origin: fork (montimage-projects/mmt-security @1f4a603).
- **Complaint:** "rule 25 (overlapping IP fragments, reverse/lower offset) misses the attack when the fragments carry IP ID 0." Type false_negative, source lab_reproduction.
- **Reproduced:** yes, on crafted traces only. With the stock reverse-overlap check rewritten to ID 0, the original rule gives 0 alerts and the fix gives 1. On 3 ID-0 datagrams the counts are 0 and 3. The lab could not carry the attack: its Docker bridge drops overlapping datagrams.
- **Root cause:** logic. Event 1 requires `ip.identification > 0`. The guard was really there to keep unfragmented ID-0 packets (Linux DF traffic) out of event 2, and it hides every ID-0 attack.
- **Fix:** delete the guard and require event 2 to be a fragment: `ip.mf_flag == 1 || ip.frag_offset > 0`.
- **Verdicts:** recall guard COMPLETE (valgrind 20 runs clean). Regression diff COMPLETE (97 checks; only `25.ip_frag_overlap_reverse` changes, by one attribute in its alert line).
- **Status:** PARTIAL. The attack evidence is synthetic. The fix also changes behaviour for nonzero IDs: a fragment followed by an unfragmented packet reusing its ID no longer alerts.
- **Not changed:** rules 21, 22, 23, 24 and 75 share the guard and need their own reviews.
