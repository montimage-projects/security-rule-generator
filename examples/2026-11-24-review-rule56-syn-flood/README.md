# Review of rule 56 (SYN flooding) — false positives on parallel connections

A worked example of the `mmt-rule-review` skill, run on 2026-11-24 from a one-sentence request with no evidence. The review found its own traces (stock checks, lab captures, crafted traces).
Result: PARTIAL. The fixed rule counts uncompleted handshakes per destination. It is silent on the reported kind of traffic and now sees spoofed and slow floods, with three measured evasions and one measured new false positive.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes and the rejected candidates.
- `rules/56.syn_flooding.xml` — the fixed rule (same property id 56).
- `rules/56.syn_flooding.upstream.xml` — the upstream original, superseded, kept for comparison
- `recall-guard.txt`, `candidates.txt`, `tuning.txt`, `handshake-census.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md` — what each trace label is and how to make an equivalent one. No capture is stored here.
