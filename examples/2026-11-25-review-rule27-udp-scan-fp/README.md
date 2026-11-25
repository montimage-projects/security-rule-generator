# Review of rule 27 (UDP scan) — false positives on Tailscale path discovery and LAN broadcasts

A worked example of the `mmt-rule-review` skill, run on 2026-11-25 on the fork rule with the most field alerts since the fork engine went live (728 in under 20 hours, 1,583 in 3 days).
Result: PARTIAL. The fixed rule is silent on the reported traffic (Tailscale disco pings to many ports of one peer, discovery broadcasts) and keeps every UDP scan alert. It has two measured evasions, one measured false positive outside this complaint (UDP traceroute), and its field effect is estimated, not replayed.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes, the field evidence, the discriminators, the rejected candidates and why the rule reads `udp.p_data`.
- `rules/27.udp_scan.xml` — the fixed rule (same property id 27).
- `rules/27.udp_scan.upstream.xml` — the original (the fork's rule 27 at 1f4a603), superseded, kept for comparison.
- `recall-guard.txt`, `candidates.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md`, `session-shape.txt` — what each trace label is, its measured shape and how to make an equivalent one. No capture is stored here.
