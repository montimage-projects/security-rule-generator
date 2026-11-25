# Review of rule 44 (TCP ACK scan) — false positives on long-lived streams

A worked example of the `mmt-rule-review` skill, run on 2026-11-24 from a one-sentence request.
Result: PARTIAL. The fixed rule is silent on the reported traffic and keeps the scan alerts, with one measured evasion and one measured remaining false positive.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes and the rejected candidates.
- `rules/44.TCP_ACK_scan.xml` — the fixed rule (same property id 44).
- `rules/44.TCP_ACK_scan.upstream.xml` — the upstream original, superseded, kept for comparison
- `recall-guard.txt`, `candidates.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md` — what each trace label is and how to make an equivalent one. No capture is stored here.
