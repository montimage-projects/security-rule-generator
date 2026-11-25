# Review of mmt-security rule 1 (ssh brute force) — false positive on repeated good logins

A worked example of the `mmt-rule-review` skill, started from a one-sentence request with no evidence.
Result: PARTIAL. The fixed rule is silent on the reported traffic (three git operations over SSH,
1 alert before, 0 after) and on four successful logins in a row, and still alerts on the
brute-force traces, but it has measured evasions. Read `report.md` first.

- `rules/1.ssh.xml` — the fixed rule (same property id, counts short ssh sessions instead of SYN packets)
- `rules/1.ssh.upstream.xml` — the upstream original, superseded, kept for comparison
- `feedback.json`, `brief.md` — the request; `research.md` — the audit and the rejected candidates
- `recall-guard.txt`, `regression-*.txt`, `candidates.txt`, `session-shape.txt` — saved outputs behind every number
- `traces.md` — what each trace label is and how to make an equivalent one (no capture is stored here)
