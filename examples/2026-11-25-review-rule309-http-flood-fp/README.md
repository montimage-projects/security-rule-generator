# Review of rule 309 (TII-SSRC-23 HTTP request flood) — false positives on apt and VPN connectivity checks

A worked example of the `mmt-rule-review` skill, run on 2026-11-25 on a vendored rule of the 2026-11-19 TII-SSRC-23 example (its rule 234, renumbered 309 when deployed), the rule with the second most field alerts since the fork engine went live.
Result: PARTIAL. The fixed rule is silent on the reported traffic (apt and Tailscale captive-portal checks adding up across servers) and keeps every flood alert. It still alerts on one client sending 20 or more requests to one server in one second, as the original does. A pipelined flood stays invisible, as before. Its field effect is estimated, not replayed.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes, the field evidence, the senders, the discriminators and the rejected candidates.
- `rules/309.http_request_flood.xml` — the fixed rule (same property id 309).
- `rules/309.http_request_flood.upstream.xml` — the original (the example's rule 234 renumbered 309), superseded, kept for comparison.
- `recall-guard.txt`, `candidates.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md`, `session-shape.txt` — what each trace label is, its measured shape and how to make an equivalent one. No capture is stored here.
