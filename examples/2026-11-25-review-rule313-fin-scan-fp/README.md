# Review of rule 313 (TII-SSRC-23 TCP FIN/Maimon scan) — false positives on ordinary connection closes

A worked example of the `mmt-rule-review` skill, run on 2026-11-25 from a one-sentence request about a vendored rule of the 2026-11-19 TII-SSRC-23 example (its rule 238, renumbered 313 when deployed).
Result: PARTIAL. The fixed rule is silent on the reported traffic and keeps every FIN and Maimon scan alert. It has two measured evasions and one measured remaining false positive, and its field effect is estimated, not replayed.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes, the field evidence, the comparison with rule 44, the rejected candidates and the sibling rules.
- `rules/313.tcp_fin_scan.xml` — the fixed rule (same property id 313).
- `rules/313.tcp_fin_scan.upstream.xml` — the original (the example's rule 238 renumbered 313), superseded, kept for comparison
- `recall-guard.txt`, `candidates.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md`, `session-shape.txt` — what each trace label is, its measured shape and how to make an equivalent one. No capture is stored here.
