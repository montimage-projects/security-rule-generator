# False positives on the CSE-CIC-IDS2018 benign subset

Re-run 2026-12-06 with the revised rules. The 2026-12-05 numbers and the control run are in `../refresh-diff.md`. `per_sid_characterization.csv` was recounted from this run's alerts; 1092222 and 1092223 are new, from this run only.

- **Subset:** the pilot's, defined in `examples/2026-12-02-attack-us26/evidence/fp-subset/`. It covers 2018-02-14, 204 host captures, 4,259,831 one-way and 2,230,228 two-way flows (`denominators.csv`). All 204 sha256 matched the pilot manifest.
- **Counting:** every alert is a false positive, and FPR is FP flows / flows, the paper's per-flow definition.
- **Columns:** they follow the pilot's `fp/summary.csv`. TP, FTTAR and GM are empty because there are no batch-2 true positives until the captures are published.
- **Files:**
  - `summary.csv`: one row per ruleset.
  - `per_sid.csv`: FP alerts and flows per sid, with the repaired (28) and clean-desktop (10) capture splits.
  - `per_sid_characterization.csv`: direction and private/public endpoints of the top sids' alerts.
  - `mmt_msgsize262144_*.csv`: MMT re-run with `input.max_message_size` 262144. The counts are identical to the headline run.
  - `rules.sha256`: the rules replayed, hashed at the start and end of the run.
  - `fp_run.log`: the run log.
