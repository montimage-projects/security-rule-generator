# Review of rule 40 (TCP SYN scan): slow scans missed

A worked example of the `mmt-rule-review` skill, run on 2026-11-25 from a one-sentence lab-reproduction request.
Result: PARTIAL. Slow nmap SYN scans (`-T2`, `--max-rate 50`) went from 0 to 97 alerts and fast scans kept their 97. Shared-timestamp probes were not reproduced on a capture and are declared as an evasion. One benign burst of service checks still alerts, as it did before.

- `report.md` has the result, the numbers and the limits. `research.md` has the audit notes and the window ladder.
- `rules/40.TCP_SYN_scan.xml` is the fixed rule (same property id 40, window 1000 ms).
- `rules/40.TCP_SYN_scan.upstream.xml` is the original from the fork, superseded, kept for comparison
- `recall-guard.txt`, `candidates.txt` and `regression-*.txt` are the saved outputs every number comes from.
- `traces.md` and `session-shape.txt` say what each trace label is and how to make an equivalent one. No capture is stored here.
