# False positives on the CSE-CIC-IDS2018 benign subset (batch 3)

The pilot's subset (`examples/2026-12-02-attack-us26/evidence/fp-subset/`): Wednesday 2018-02-14, 204 per-host
captures, 40,637,634 packets, 4,259,831 one-way flows (2,230,228 two-way; `denominators.csv`). Every alert is a false
positive. Produced by `../scripts/eval3.sh` (phase `fp`) and batch 2's `fp_score.py`.

| File | What it is |
|---|---|
| `summary.csv` | Per ruleset: FP flows, FPR one-way and two-way, raw alerts, distinct sids, captures with alerts, MMT dropped reports. TP, FTTAR and GM columns are empty until the batch-3 captures exist. |
| `per_sid.csv` | Per alerting sid: alerts, FP flows, captures, alerts on the 28 truncation-repaired and 10 clean-desktop captures, alerts between two private hosts |
| `denominators.csv` | Flow denominators |
| `rules.sha256` | Hashes of the replayed rule files and compiled MMT `.so`, taken before the run and checked after it |
| `fp_run.log` | Start and end lines: 612 jobs, 0 failed, rules unchanged during the run |
| `mmt_msgsize262144_*` | MMT sensitivity run with `input.max_message_size 262144`: 0 dropped reports and the same FP counts |
