# Review of rule 77 (Log4Shell) — missed lookups

A worked example of the `mmt-rule-review` skill, run on 2026-11-24 from a false-negative request: a plain JNDI lookup in the User-Agent raised no alert.
Result: PARTIAL. The fixed rule catches all 10 lookups of the lab trace (the original: 4) and stays silent on benign HTTP. Two evasions remain, both measured.

- `report.md` — the result, the numbers and the limits; `research.md` — the audit notes and the rejected candidates.
- `rules/77.log4shell_attack.xml` — the fixed rule (same property id 77).
- `rules/77.log4shell_attack.upstream.xml` — the upstream original, superseded, kept for comparison
- `recall-guard.txt`, `candidates.txt`, `attribute-probe.txt`, `regression-*.txt` — the saved outputs every number comes from.
- `traces.md` — what each trace label is and how to make an equivalent one; `craft_traces.py` — the scapy recipe of the crafted traces. No capture is stored here.
