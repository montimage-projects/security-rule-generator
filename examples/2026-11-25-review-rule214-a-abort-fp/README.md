# Review of mmt-security rule 214 (unexpected DICOM A-ABORT): false positive on normal aborts

A worked example of the `mmt-rule-review` skill, started from a one-sentence complaint with no evidence.

Result: PARTIAL.
- The fixed rule is silent on the normal aborts that the original alerted on: 7 lab captures and 1 stock check, 8 → 0.
- It still alerts on every live A-ABORT injection that took effect in the lab.
- It no longer reports injections that the receiver dropped, and three evasions are declared.

Read `report.md` first.

Files:
- `rules/214.detect_unexpected_abort.xml`: the fixed rule. Same property id. It alerts when the A-ABORT's claimed sender then sends at the A-ABORT's own TCP sequence number.
- `rules/214.detect_unexpected_abort.upstream.xml`: the fork original, superseded, kept for comparison.
- `feedback.json`, `brief.md`: the request and the unattended questions. `research.md`: the PS3.8 definition of "unexpected", the reproduction and the root cause.
- `recall-guard.txt`, `regression-*.txt`, `candidates.txt`, `session-shape.txt`: the saved outputs behind every number.
- `traces.md`: what each trace label is and how it was made. No capture is stored here.
