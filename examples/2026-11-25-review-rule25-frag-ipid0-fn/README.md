# Review: rule 25 misses overlapping fragments with IP ID 0

A measured review of mmt-security rule 25 (overlapping IPv4 fragments in reverse order) after a report that the rule misses the attack when the fragments carry IP ID 0. Result: **PARTIAL**. A fix is delivered, and both the recall guard and the regression diff say COMPLETE. The status is lowered because every attack trace is synthetic: the lab network dropped the overlapping datagrams before they could be captured.

- `rules/25.ip_frag.xml`: the fixed rule (same property id and file name).
- `rules/25.ip_frag.upstream.xml`: the original from the fork at 1f4a603, superseded.
- `report.md`: the full review. `brief.md`: one page. `research.md`: the root cause and why the guard existed.
- `traces.md`, `session-shape.txt`: every trace, described in words and packet shapes. No capture is included.
- `candidates.txt`: the four options measured on the same traces.
- `recall-guard.txt`, `regression-*.txt`: the saved verdicts. `attribute-probe.txt`: the MMT-DPI attributes the fix relies on.
- `craft_traces.py` (scapy, no network) and `lab_generator.py` (the cyberlab generator) reproduce the traces. `questions.md` lists the decisions taken unattended.
